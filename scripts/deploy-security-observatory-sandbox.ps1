[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TargetOrg,

    [switch]$SelfCalloutPrincipalExists,

    [switch]$AdminPrincipalReady,

    [switch]$ResumeSelfCalloutSetup,

    [int]$WaitMinutes = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$script:LastSfOperation = "deployment helper validation"
$allowedInformationalWarningPattern = '^org-api-version configuration overridden at [0-9]+\.[0-9]+$'

$localOnlyNebulaFieldsDir = "local-only-metadata/nebula-logentry-fields/objects/LogEntry__c/fields"
$coreManifestPath = "manifest/security-observatory-core.xml"
$trackedExternalCredentialPath = "force-app/main/default/externalCredentials/Security_Observatory_Self_EC.externalCredential-meta.xml"
$ephemeralBootstrapDirectoryPrefix = "security-observatory-source-bootstrap-"
$adminPermissionSetName = "Security_Observatory_Admin"
$safePermissionSets = @(
    "Security_Observatory_Admin",
    "Security_Observatory_Finance",
    "Security_Observatory_Viewer"
)
$nonAdminSafePermissionSets = @(
    "Security_Observatory_Finance",
    "Security_Observatory_Viewer"
)
$selfCalloutAuthProviderName = "Security_Observatory_Self_Auth"
$selfCalloutExternalClientAppName = "Security_Observatory_Self_Client"
$selfCalloutExternalCredentialName = "Security_Observatory_Self_EC"
$selfCalloutPrincipalName = "Security_Observatory_Self_Principal"
$selfCalloutNamedCredentialName = "Security_Observatory_Self"
$selfCalloutPrincipalReference = "$selfCalloutExternalCredentialName-$selfCalloutPrincipalName"
$sourceDevelopmentScope = "api refresh_token"
$sourceDevelopmentApiVersion = "67.0"
$criticalFieldVisibilityChecks = @(
    [pscustomobject]@{ SObject = "Security_Source_Org__c"; Field = "Org_Id__c" },
    [pscustomobject]@{ SObject = "Security_Scan__c"; Field = "CorrelationId__c" },
    [pscustomobject]@{ SObject = "Security_Asset__c"; Field = "AssetKey__c" }
)

function Invoke-SfCaptured {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$Operation
    )

    $script:LastSfOperation = $Operation
    $previousErrorActionPreference = $ErrorActionPreference
    $stdoutPath = $null
    $stderrPath = $null
    $commandExitCode = 1
    $stdout = ""
    $stderr = ""
    $captureCleanupFailed = $false
    try {
        $stdoutPath = [System.IO.Path]::GetTempFileName()
        $stderrPath = [System.IO.Path]::GetTempFileName()
        $ErrorActionPreference = "Continue"
        & sf @Arguments 1> $stdoutPath 2> $stderrPath
        $commandExitCode = $LASTEXITCODE
        $stdout = [System.IO.File]::ReadAllText($stdoutPath)
        $stderr = [System.IO.File]::ReadAllText($stderrPath)
    }
    catch {
        throw "Salesforce CLI operation could not start: $Operation."
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
        foreach ($capturePath in @($stdoutPath, $stderrPath)) {
            if (
                -not [string]::IsNullOrWhiteSpace($capturePath) -and
                (Test-Path -LiteralPath $capturePath)
            ) {
                try {
                    [System.IO.File]::WriteAllText($capturePath, [string]::Empty)
                }
                catch {
                    # The removal attempt below remains mandatory even if truncation fails.
                }
                try {
                    Remove-Item -LiteralPath $capturePath -Force -ErrorAction Stop
                }
                catch {
                    $captureCleanupFailed = $true
                }
            }
        }
        if ($captureCleanupFailed) {
            throw "Temporary Salesforce CLI capture cleanup failed: $Operation."
        }
    }

    return [pscustomobject]@{
        ExitCode = $commandExitCode
        StdOut = $stdout
        StdErr = $stderr
    }
}

function Invoke-SfCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$Operation
    )

    $commandResult = Invoke-SfCaptured -Arguments $Arguments -Operation $Operation

    if ($commandResult.ExitCode -ne 0) {
        throw "Salesforce CLI operation failed: $Operation."
    }
}

function Get-SfJson {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$Operation,
        [string[]]$AllowedWarningPatterns = @()
    )

    $commandResult = Invoke-SfCaptured -Arguments $Arguments -Operation $Operation

    if ($commandResult.ExitCode -ne 0) {
        throw "Salesforce CLI operation failed: $Operation."
    }

    try {
        $jsonResult = $commandResult.StdOut | ConvertFrom-Json
    }
    catch {
        throw "Salesforce CLI returned malformed JSON: $Operation."
    }

    $statusCode = 0
    $hasValidStatus = $false
    if ($null -ne $jsonResult -and $jsonResult.PSObject.Properties.Name -contains "status") {
        $hasValidStatus = [int]::TryParse([string]$jsonResult.status, [ref]$statusCode)
    }

    $hasDisallowedWarning = $false
    if ($null -ne $jsonResult -and $jsonResult.PSObject.Properties.Name -contains "warnings") {
        foreach ($warning in @($jsonResult.warnings)) {
            $trimmedWarning = ([string]$warning).Trim()
            $isAllowedWarning = $trimmedWarning -cmatch $allowedInformationalWarningPattern
            if (-not $isAllowedWarning) {
                foreach ($allowedWarningPattern in $AllowedWarningPatterns) {
                    if ($trimmedWarning -cmatch $allowedWarningPattern) {
                        $isAllowedWarning = $true
                        break
                    }
                }
            }
            if (-not $isAllowedWarning) {
                $hasDisallowedWarning = $true
                break
            }
        }
    }

    if (
        $null -eq $jsonResult -or
        -not $hasValidStatus -or
        $statusCode -ne 0 -or
        $jsonResult.PSObject.Properties.Name -notcontains "result" -or
        $null -eq $jsonResult.result -or
        $hasDisallowedWarning -or
        ($jsonResult.PSObject.Properties.Name -contains "errors" -and @($jsonResult.errors).Count -gt 0)
    ) {
        throw "Salesforce CLI returned an invalid success response: $Operation."
    }

    return $jsonResult
}

function Assert-SecurityObservatoryCriticalFieldVisibility {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetOrgAlias
    )

    $missingFields = @()

    foreach ($fieldCheck in $criticalFieldVisibilityChecks) {
        try {
            $describeResult = Get-SfJson -Operation "field visibility check for $($fieldCheck.SObject)" -Arguments @(
                "sobject",
                "describe",
                "--target-org",
                $TargetOrgAlias,
                "--sobject",
                $fieldCheck.SObject,
                "--json"
            )
        }
        catch {
            throw "Security Observatory metadata/FLS preflight failed. Required object describe was unavailable for $($fieldCheck.SObject). Either metadata deployment or Security_Observatory_Admin/FLS assignment is incomplete. sf sobject describe honours FLS; do not infer missing metadata solely from an unpermissioned describe result."
        }

        if (
            $describeResult.PSObject.Properties.Name -notcontains "result" -or
            $null -eq $describeResult.result -or
            $describeResult.result.PSObject.Properties.Name -notcontains "fields"
        ) {
            throw "Security Observatory metadata/FLS preflight failed. Salesforce CLI returned an incomplete describe result for $($fieldCheck.SObject)."
        }

        $fieldNames = @($describeResult.result.fields | ForEach-Object { $_.name })
        if ($fieldNames -notcontains $fieldCheck.Field) {
            $missingFields += "$($fieldCheck.SObject).$($fieldCheck.Field)"
        }
    }

    if ($missingFields.Count -gt 0) {
        throw "Security Observatory metadata/FLS preflight failed. Required fields are not visible to the current validating user: $($missingFields -join ', '). Either metadata deployment or Security_Observatory_Admin/FLS assignment is incomplete. sf sobject describe honours FLS; do not infer missing metadata solely from an unpermissioned describe result."
    }

    Write-Host ""
    Write-Host "Security Observatory metadata/FLS preflight passed for required clean-org fields." -ForegroundColor Green
}

function Test-SfMetadataMemberExists {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetOrgAlias,
        [Parameter(Mandatory = $true)]
        [string]$MetadataType,
        [Parameter(Mandatory = $true)]
        [string]$MetadataName
    )

    $operation = "metadata name check for ${MetadataType}:$MetadataName"
    $noMetadataWarningPattern = "^No metadata found for type: $([regex]::Escape($MetadataType)) in org: [^\r\n]+\.$"
    $listResult = Get-SfJson -Operation $operation -AllowedWarningPatterns @(
        $noMetadataWarningPattern
    ) -Arguments @(
        "org",
        "list",
        "metadata",
        "--metadata-type",
        $MetadataType,
        "--target-org",
        $TargetOrgAlias,
        "--json"
    )

    if (
        $listResult.PSObject.Properties.Name -notcontains "result" -or
        $null -eq $listResult.result -or
        -not ($listResult.result -is [System.Array])
    ) {
        throw "Salesforce CLI returned an incomplete metadata list: $operation."
    }

    $members = @($listResult.result)
    $noMetadataWarningCount = 0
    if ($listResult.PSObject.Properties.Name -contains "warnings") {
        foreach ($warning in @($listResult.warnings)) {
            if (([string]$warning).Trim() -cmatch $noMetadataWarningPattern) {
                $noMetadataWarningCount += 1
            }
        }
    }

    if (
        $noMetadataWarningCount -gt 1 -or
        ($noMetadataWarningCount -eq 1 -and $members.Count -ne 0)
    ) {
        throw "Salesforce CLI returned an inconsistent metadata list: $operation."
    }

    foreach ($member in $members) {
        if (
            $null -eq $member -or
            $member.PSObject.Properties.Name -notcontains "type" -or
            $member.PSObject.Properties.Name -notcontains "fullName" -or
            -not ($member.type -is [string]) -or
            [string]::IsNullOrWhiteSpace($member.type) -or
            -not ($member.fullName -is [string]) -or
            [string]::IsNullOrWhiteSpace($member.fullName)
        ) {
            throw "Salesforce CLI returned a malformed metadata member: $operation."
        }
    }

    $exactMatches = @(
        $members | Where-Object {
            $_.type -ceq $MetadataType -and $_.fullName -ceq $MetadataName
        }
    )

    if ($exactMatches.Count -gt 1) {
        throw "Salesforce CLI returned ambiguous duplicate metadata members: $operation."
    }

    return $exactMatches.Count -eq 1
}

function Test-SfDeploymentSuccessResponse {
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$CommandResult
    )

    if ($CommandResult.ExitCode -ne 0) {
        return $false
    }

    try {
        $jsonResult = $CommandResult.StdOut | ConvertFrom-Json
    }
    catch {
        return $false
    }

    $statusCode = 0
    $hasValidStatus = (
        $null -ne $jsonResult -and
        $jsonResult.PSObject.Properties.Name -contains "status" -and
        [int]::TryParse([string]$jsonResult.status, [ref]$statusCode)
    )
    if (
        -not $hasValidStatus -or
        $statusCode -ne 0 -or
        $jsonResult.PSObject.Properties.Name -notcontains "result" -or
        $null -eq $jsonResult.result -or
        $jsonResult.result.PSObject.Properties.Name -notcontains "status" -or
        $jsonResult.result.status -cne "Succeeded" -or
        $jsonResult.result.PSObject.Properties.Name -notcontains "success" -or
        $jsonResult.result.success -ne $true -or
        $jsonResult.result.PSObject.Properties.Name -notcontains "done" -or
        $jsonResult.result.done -ne $true -or
        ($jsonResult.PSObject.Properties.Name -contains "errors" -and @($jsonResult.errors).Count -gt 0)
    ) {
        return $false
    }

    if ($jsonResult.PSObject.Properties.Name -contains "warnings") {
        foreach ($warning in @($jsonResult.warnings)) {
            if (([string]$warning).Trim() -cnotmatch $allowedInformationalWarningPattern) {
                return $false
            }
        }
    }

    return $true
}

function Write-CompletionState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$State,
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    Write-Host ""
    Write-Host $State -ForegroundColor Yellow
    Write-Host $Message -ForegroundColor Yellow
}

function Write-XmlDocument {
    param(
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlDocument]$Document,
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $parentDirectory = Split-Path -Parent $Path
    $null = [System.IO.Directory]::CreateDirectory($parentDirectory)
    $writerSettings = New-Object System.Xml.XmlWriterSettings
    $writerSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $writerSettings.Indent = $true
    $writerSettings.OmitXmlDeclaration = $false
    $writer = $null
    try {
        $writer = [System.Xml.XmlWriter]::Create($Path, $writerSettings)
        $Document.Save($writer)
    }
    finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        }
    }
}

function New-EphemeralBootstrapDirectory {
    $temporaryBasePath = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    $candidatePath = [System.IO.Path]::GetFullPath(
        (Join-Path $temporaryBasePath ($ephemeralBootstrapDirectoryPrefix + [guid]::NewGuid().ToString("N")))
    )
    $repositoryBoundary = [System.IO.Path]::GetFullPath($repoRoot).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    ) + [System.IO.Path]::DirectorySeparatorChar

    if ($candidatePath.StartsWith($repositoryBoundary, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Ephemeral source-development bootstrap path resolved inside the repository boundary."
    }

    $null = [System.IO.Directory]::CreateDirectory($candidatePath)
    return $candidatePath
}

function Remove-EphemeralBootstrapDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    $temporaryBoundary = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    ) + [System.IO.Path]::DirectorySeparatorChar
    $repositoryBoundary = [System.IO.Path]::GetFullPath($repoRoot).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    ) + [System.IO.Path]::DirectorySeparatorChar
    if (
        -not $resolvedPath.StartsWith($temporaryBoundary, [System.StringComparison]::OrdinalIgnoreCase) -or
        $resolvedPath.StartsWith($repositoryBoundary, [System.StringComparison]::OrdinalIgnoreCase) -or
        -not [System.IO.Path]::GetFileName($resolvedPath).StartsWith($ephemeralBootstrapDirectoryPrefix, [System.StringComparison]::Ordinal)
    ) {
        $script:LastSfOperation = "temporary source-development bootstrap cleanup"
        throw "Temporary source-development bootstrap cleanup target failed validation."
    }

    try {
        if (Test-Path -LiteralPath $resolvedPath) {
            Remove-Item -LiteralPath $resolvedPath -Recurse -Force -ErrorAction Stop
        }
    }
    catch {
        $script:LastSfOperation = "temporary source-development bootstrap cleanup"
        throw "Temporary source-development bootstrap cleanup failed."
    }

    if (Test-Path -LiteralPath $resolvedPath) {
        $script:LastSfOperation = "temporary source-development bootstrap cleanup"
        throw "Temporary source-development bootstrap cleanup could not be confirmed."
    }
}

function New-DependencySafeCoreManifest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    $trackedManifestPath = Join-Path $repoRoot $coreManifestPath
    $document = New-Object System.Xml.XmlDocument
    $document.PreserveWhitespace = $true
    $document.Load($trackedManifestPath)
    $namespaceUri = "http://soap.sforce.com/2006/04/metadata"
    $namespaceManager = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
    $namespaceManager.AddNamespace("md", $namespaceUri)
    $expectedExclusions = @(
        "ExternalCredential:$selfCalloutExternalCredentialName",
        "NamedCredential:$selfCalloutNamedCredentialName",
        "PermissionSet:$adminPermissionSetName"
    )
    $originalMemberKeys = @()

    foreach ($typeNode in @($document.SelectNodes("/md:Package/md:types", $namespaceManager))) {
        $typeNameNodes = @($typeNode.SelectNodes("md:name", $namespaceManager))
        if ($typeNameNodes.Count -ne 1 -or [string]::IsNullOrWhiteSpace($typeNameNodes[0].InnerText)) {
            throw "Tracked core manifest contains a malformed metadata type."
        }
        foreach ($memberNode in @($typeNode.SelectNodes("md:members", $namespaceManager))) {
            $originalMemberKeys += "$($typeNameNodes[0].InnerText):$($memberNode.InnerText)"
        }
    }

    foreach ($expectedExclusion in $expectedExclusions) {
        $separatorIndex = $expectedExclusion.IndexOf(":")
        $metadataType = $expectedExclusion.Substring(0, $separatorIndex)
        $metadataName = $expectedExclusion.Substring($separatorIndex + 1)
        $matchingNodes = @(
            $document.SelectNodes("/md:Package/md:types[md:name='$metadataType']/md:members[.='$metadataName']", $namespaceManager)
        )
        if ($matchingNodes.Count -ne 1) {
            throw "Tracked core manifest did not contain exactly one required bootstrap exclusion: $expectedExclusion."
        }
        $null = $matchingNodes[0].ParentNode.RemoveChild($matchingNodes[0])
    }

    foreach ($typeNode in @($document.SelectNodes("/md:Package/md:types", $namespaceManager))) {
        if (@($typeNode.SelectNodes("md:members", $namespaceManager)).Count -eq 0) {
            $null = $typeNode.ParentNode.RemoveChild($typeNode)
        }
    }

    $remainingMemberKeys = @()
    foreach ($typeNode in @($document.SelectNodes("/md:Package/md:types", $namespaceManager))) {
        $typeName = $typeNode.SelectSingleNode("md:name", $namespaceManager).InnerText
        foreach ($memberNode in @($typeNode.SelectNodes("md:members", $namespaceManager))) {
            $remainingMemberKeys += "${typeName}:$($memberNode.InnerText)"
        }
    }
    $actualExclusions = @($originalMemberKeys | Where-Object { $remainingMemberKeys -cnotcontains $_ })
    $unexpectedAdditions = @($remainingMemberKeys | Where-Object { $originalMemberKeys -cnotcontains $_ })
    if (
        $actualExclusions.Count -ne $expectedExclusions.Count -or
        @($expectedExclusions | Where-Object { $actualExclusions -cnotcontains $_ }).Count -ne 0 -or
        $unexpectedAdditions.Count -ne 0
    ) {
        throw "Ephemeral core manifest dependency exclusions did not match the approved contract."
    }

    Write-XmlDocument -Document $document -Path $DestinationPath
}

function Get-RequiredXmlChildText {
    param(
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlNode]$Parent,
        [Parameter(Mandatory = $true)]
        [string]$ChildName,
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlNamespaceManager]$NamespaceManager
    )

    $nodes = @($Parent.SelectNodes("md:$ChildName", $NamespaceManager))
    if ($nodes.Count -ne 1) {
        throw "Tracked External Credential contains an invalid $ChildName contract."
    }
    return $nodes[0].InnerText
}

function New-SourceDevelopmentExternalCredential {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    $sourcePath = Join-Path $repoRoot $trackedExternalCredentialPath
    $document = New-Object System.Xml.XmlDocument
    $document.PreserveWhitespace = $true
    $document.Load($sourcePath)
    $originalOuterXml = $document.OuterXml
    $namespaceUri = "http://soap.sforce.com/2006/04/metadata"
    $namespaceManager = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
    $namespaceManager.AddNamespace("md", $namespaceUri)

    $protocolNodes = @($document.SelectNodes("/md:ExternalCredential/md:authenticationProtocol", $namespaceManager))
    if ($protocolNodes.Count -ne 1 -or $protocolNodes[0].InnerText -cne "Oauth") {
        throw "Tracked External Credential authentication protocol does not match the approved source-development contract."
    }

    $parameterNodes = @($document.SelectNodes("/md:ExternalCredential/md:externalCredentialParameters", $namespaceManager))
    $bindingNodes = @(
        $parameterNodes | Where-Object {
            $_.SelectNodes("md:authProvider|md:externalAuthIdentityProvider", $namespaceManager).Count -gt 0 -or
            $_.SelectNodes("md:parameterName[.='AuthProvider' or .='ExternalAuthIdentityProvider']", $namespaceManager).Count -gt 0 -or
            $_.SelectNodes("md:parameterType[.='AuthProvider' or .='ExternalAuthIdentityProvider']", $namespaceManager).Count -gt 0
        }
    )
    if ($bindingNodes.Count -ne 0) {
        throw "Tracked External Credential must remain unbound before source-development bootstrap."
    }

    $scopeNodes = @(
        $parameterNodes | Where-Object {
            $_.SelectNodes("md:parameterName[.='Scope']", $namespaceManager).Count -eq 1
        }
    )
    if (
        $scopeNodes.Count -ne 1 -or
        (Get-RequiredXmlChildText -Parent $scopeNodes[0] -ChildName "parameterGroup" -NamespaceManager $namespaceManager) -cne "DefaultGroup" -or
        (Get-RequiredXmlChildText -Parent $scopeNodes[0] -ChildName "parameterType" -NamespaceManager $namespaceManager) -cne "AuthParameter" -or
        (Get-RequiredXmlChildText -Parent $scopeNodes[0] -ChildName "parameterValue" -NamespaceManager $namespaceManager) -cne $sourceDevelopmentScope
    ) {
        throw "Tracked External Credential scope does not match the approved source-development contract."
    }

    $principalNodes = @(
        $parameterNodes | Where-Object {
            $_.SelectNodes("md:parameterType[.='NamedPrincipal']", $namespaceManager).Count -eq 1
        }
    )
    if (
        $principalNodes.Count -ne 1 -or
        (Get-RequiredXmlChildText -Parent $principalNodes[0] -ChildName "parameterGroup" -NamespaceManager $namespaceManager) -cne $selfCalloutPrincipalName -or
        (Get-RequiredXmlChildText -Parent $principalNodes[0] -ChildName "parameterName" -NamespaceManager $namespaceManager) -cne $selfCalloutPrincipalName -or
        (Get-RequiredXmlChildText -Parent $principalNodes[0] -ChildName "sequenceNumber" -NamespaceManager $namespaceManager) -cne "1"
    ) {
        throw "Tracked External Credential Named Principal does not match the approved source-development contract."
    }

    $bindingNode = $document.CreateElement("externalCredentialParameters", $namespaceUri)
    foreach ($bindingPart in @(
        [pscustomobject]@{ Name = "authProvider"; Value = $selfCalloutAuthProviderName },
        [pscustomobject]@{ Name = "parameterGroup"; Value = "DefaultGroup" },
        [pscustomobject]@{ Name = "parameterName"; Value = "AuthProvider" },
        [pscustomobject]@{ Name = "parameterType"; Value = "AuthProvider" }
    )) {
        $childNode = $document.CreateElement($bindingPart.Name, $namespaceUri)
        $childNode.InnerText = $bindingPart.Value
        $null = $bindingNode.AppendChild($childNode)
    }
    $null = $scopeNodes[0].ParentNode.InsertAfter($bindingNode, $scopeNodes[0])

    $verificationDocument = $document.Clone()
    $verificationNamespaceManager = New-Object System.Xml.XmlNamespaceManager($verificationDocument.NameTable)
    $verificationNamespaceManager.AddNamespace("md", $namespaceUri)
    $generatedBindingNodes = @(
        $verificationDocument.SelectNodes(
            "/md:ExternalCredential/md:externalCredentialParameters[md:authProvider='$selfCalloutAuthProviderName' and md:parameterGroup='DefaultGroup' and md:parameterName='AuthProvider' and md:parameterType='AuthProvider']",
            $verificationNamespaceManager
        )
    )
    if ($generatedBindingNodes.Count -ne 1) {
        throw "Ephemeral External Credential binding did not match the compiler-proven API-v67 contract."
    }
    $null = $generatedBindingNodes[0].ParentNode.RemoveChild($generatedBindingNodes[0])
    if ($verificationDocument.OuterXml -cne $originalOuterXml) {
        throw "Ephemeral External Credential changed metadata outside the approved Auth Provider binding."
    }

    Write-XmlDocument -Document $document -Path $DestinationPath
}

function Assert-EphemeralBootstrapTreeContainsNoSensitiveValues {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $sensitiveElementPattern = '<\s*(consumerKey|consumerSecret|accessToken|refreshToken|sessionId|authorizationCode|password|privateKey|certificateBody)\b'
    foreach ($file in @(Get-ChildItem -LiteralPath $Path -Recurse -File)) {
        $content = [System.IO.File]::ReadAllText($file.FullName)
        $contentWithoutMetadataNamespace = $content.Replace(
            "http://soap.sforce.com/2006/04/metadata",
            ""
        )
        if (
            $content -match $sensitiveElementPattern -or
            $contentWithoutMetadataNamespace -match 'https?://' -or
            $content -match '00D[A-Za-z0-9]{12,15}!'
        ) {
            throw "Ephemeral source-development bootstrap contained a prohibited sensitive value."
        }
    }
}

function Assert-MetadataApiExternalCredentialPackage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,
        [Parameter(Mandatory = $true)]
        [string]$MetadataPackagePath
    )

    $packageXmlPath = Join-Path $MetadataPackagePath "package.xml"
    $metadataExternalCredentialPath = Join-Path $MetadataPackagePath "externalCredentials/Security_Observatory_Self_EC.externalCredential"
    $expectedRelativeFiles = @(
        "externalCredentials/Security_Observatory_Self_EC.externalCredential",
        "package.xml"
    )
    $actualRelativeFiles = @(
        Get-ChildItem -LiteralPath $MetadataPackagePath -Recurse -File |
            ForEach-Object {
                $_.FullName.Substring($MetadataPackagePath.Length).TrimStart(
                    [System.IO.Path]::DirectorySeparatorChar,
                    [System.IO.Path]::AltDirectorySeparatorChar
                ).Replace([System.IO.Path]::DirectorySeparatorChar, '/')
            } |
            Sort-Object
    )
    if (
        $actualRelativeFiles.Count -ne $expectedRelativeFiles.Count -or
        @($expectedRelativeFiles | Where-Object { $actualRelativeFiles -cnotcontains $_ }).Count -ne 0
    ) {
        throw "Converted Metadata API package did not contain the exact External Credential deployment payload."
    }

    $packageDocument = New-Object System.Xml.XmlDocument
    $packageDocument.Load($packageXmlPath)
    $namespaceManager = New-Object System.Xml.XmlNamespaceManager($packageDocument.NameTable)
    $namespaceManager.AddNamespace("md", "http://soap.sforce.com/2006/04/metadata")
    $typeNodes = @($packageDocument.SelectNodes("/md:Package/md:types", $namespaceManager))
    $memberNodes = @($packageDocument.SelectNodes("/md:Package/md:types/md:members", $namespaceManager))
    $typeNameNodes = @($packageDocument.SelectNodes("/md:Package/md:types/md:name", $namespaceManager))
    $versionNodes = @($packageDocument.SelectNodes("/md:Package/md:version", $namespaceManager))
    if (
        $typeNodes.Count -ne 1 -or
        $memberNodes.Count -ne 1 -or
        $memberNodes[0].InnerText -cne $selfCalloutExternalCredentialName -or
        $typeNameNodes.Count -ne 1 -or
        $typeNameNodes[0].InnerText -cne "ExternalCredential" -or
        $versionNodes.Count -ne 1 -or
        $versionNodes[0].InnerText -cne $sourceDevelopmentApiVersion
    ) {
        throw "Converted Metadata API package manifest did not match the exact External Credential contract."
    }

    $sourceDocument = New-Object System.Xml.XmlDocument
    $sourceDocument.PreserveWhitespace = $false
    $sourceDocument.Load($SourcePath)
    $metadataDocument = New-Object System.Xml.XmlDocument
    $metadataDocument.PreserveWhitespace = $false
    $metadataDocument.Load($metadataExternalCredentialPath)
    if ($metadataDocument.OuterXml -cne $sourceDocument.OuterXml) {
        throw "Converted Metadata API External Credential changed the validated source component."
    }
}

function Invoke-ExternalCredentialMetadataDeployment {
    param(
        [Parameter(Mandatory = $true)]
        [string]$MetadataPackagePath
    )

    $operation = "source-development External Credential Metadata API bootstrap"
    $commandResult = Invoke-SfCaptured -Operation $operation -Arguments @(
        "project",
        "deploy",
        "start",
        "--metadata-dir",
        $MetadataPackagePath,
        "--single-package",
        "--target-org",
        $TargetOrg,
        "--wait",
        "$WaitMinutes",
        "--json"
    )
    $hasUnambiguousCliSuccess = Test-SfDeploymentSuccessResponse -CommandResult $commandResult
    $serverComponentConfirmed = Test-SfMetadataMemberExists `
        -TargetOrgAlias $TargetOrg `
        -MetadataType "ExternalCredential" `
        -MetadataName $selfCalloutExternalCredentialName

    if (-not $serverComponentConfirmed) {
        $script:LastSfOperation = "source-development External Credential deployment verification"
        throw "Source-development External Credential deployment was not confirmed by bounded server verification."
    }

    if (-not $hasUnambiguousCliSuccess) {
        Write-Host "Server component confirmed after abnormal Salesforce CLI deployment result; the local deployment/tooling operation requires attention." -ForegroundColor Yellow
    }
}

function Invoke-PermissionSetDeployment {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$PermissionSets,
        [Parameter(Mandatory = $true)]
        [string]$Operation
    )

    $arguments = @("project", "deploy", "start", "--target-org", $TargetOrg)
    foreach ($permissionSet in $PermissionSets) {
        $arguments += @("--metadata", "PermissionSet:$permissionSet")
    }
    $arguments += @("--wait", "30")
    Invoke-SfCommand -Arguments $arguments -Operation $Operation
}

function Invoke-SourceDevelopmentDependencyBootstrap {
    $bootstrapRoot = New-EphemeralBootstrapDirectory
    try {
        $generatedManifestPath = Join-Path $bootstrapRoot "manifest/package.xml"
        New-DependencySafeCoreManifest -DestinationPath $generatedManifestPath
        Invoke-SfCommand -Operation "core dependency-safe deployment" -Arguments @(
            "project",
            "deploy",
            "start",
            "--target-org",
            $TargetOrg,
            "--manifest",
            $generatedManifestPath,
            "--wait",
            "$WaitMinutes"
        )

        Invoke-PermissionSetDeployment `
            -PermissionSets $nonAdminSafePermissionSets `
            -Operation "safe Finance and Viewer permission set deployment"

        $generatedExternalCredentialDirectory = Join-Path $bootstrapRoot "source/main/default/externalCredentials"
        $generatedExternalCredentialPath = Join-Path $generatedExternalCredentialDirectory "Security_Observatory_Self_EC.externalCredential-meta.xml"
        $metadataPackagePath = Join-Path $bootstrapRoot "mdapi"
        New-SourceDevelopmentExternalCredential -DestinationPath $generatedExternalCredentialPath
        Assert-EphemeralBootstrapTreeContainsNoSensitiveValues -Path (Join-Path $bootstrapRoot "source")
        Invoke-SfCommand -Operation "source-development External Credential Metadata API conversion" -Arguments @(
            "project",
            "convert",
            "source",
            "--source-dir",
            $generatedExternalCredentialDirectory,
            "--output-dir",
            $metadataPackagePath,
            "--api-version",
            $sourceDevelopmentApiVersion
        )
        Assert-MetadataApiExternalCredentialPackage `
            -SourcePath $generatedExternalCredentialPath `
            -MetadataPackagePath $metadataPackagePath
        Assert-EphemeralBootstrapTreeContainsNoSensitiveValues -Path $metadataPackagePath
        Invoke-ExternalCredentialMetadataDeployment -MetadataPackagePath $metadataPackagePath

        Invoke-SfCommand -Operation "Named Credential bootstrap" -Arguments @(
            "project",
            "deploy",
            "start",
            "--target-org",
            $TargetOrg,
            "--metadata",
            "NamedCredential:$selfCalloutNamedCredentialName",
            "--wait",
            "$WaitMinutes"
        )

        Invoke-SfCommand -Operation "Admin permission bootstrap" -Arguments @(
            "project",
            "deploy",
            "start",
            "--target-org",
            $TargetOrg,
            "--metadata",
            "PermissionSet:$adminPermissionSetName",
            "--wait",
            "30"
        )
    }
    finally {
        Remove-EphemeralBootstrapDirectory -Path $bootstrapRoot
    }
}

function Invoke-ResumeSourceDevelopmentDependencyBootstrap {
    param(
        [Parameter(Mandatory = $true)]
        [bool]$AuthProviderExists,
        [Parameter(Mandatory = $true)]
        [bool]$ExternalCredentialExists,
        [Parameter(Mandatory = $true)]
        [bool]$NamedCredentialExists,
        [Parameter(Mandatory = $true)]
        [bool]$AdminPermissionSetExists
    )

    Invoke-PermissionSetDeployment `
        -PermissionSets $nonAdminSafePermissionSets `
        -Operation "safe Finance and Viewer permission set deployment"

    if (-not $AuthProviderExists -or -not $ExternalCredentialExists) {
        return
    }

    if (-not $NamedCredentialExists) {
        Invoke-SfCommand -Operation "missing Named Credential bootstrap" -Arguments @(
            "project",
            "deploy",
            "start",
            "--target-org",
            $TargetOrg,
            "--metadata",
            "NamedCredential:$selfCalloutNamedCredentialName",
            "--wait",
            "$WaitMinutes"
        )
    }

    if (-not $AdminPermissionSetExists) {
        Invoke-SfCommand -Operation "missing Admin permission bootstrap" -Arguments @(
            "project",
            "deploy",
            "start",
            "--target-org",
            $TargetOrg,
            "--metadata",
            "PermissionSet:$adminPermissionSetName",
            "--wait",
            "30"
        )
    }
}

Push-Location $repoRoot
$scriptExitCode = 0

try {
    :deploymentGate do {
        if ($TargetOrg.Trim() -cmatch '^[A-Za-z][A-Za-z0-9+.-]*://') {
            $script:LastSfOperation = "target org identifier validation"
            throw "Target org must be a Salesforce CLI alias or username, not an org URL."
        }
        $null = Get-SfJson -Operation "target org access check" -Arguments @("org", "list", "limits", "--target-org", $TargetOrg, "--json")
        Write-Host "Target org access confirmed for sandbox helper." -ForegroundColor Green

        if (Test-Path (Join-Path $repoRoot $localOnlyNebulaFieldsDir)) {
            Write-Host "Optional local-only Nebula parity metadata remains outside the clean core path at $localOnlyNebulaFieldsDir." -ForegroundColor DarkGray
        }

        $authProviderExistedBeforeCore = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "AuthProvider" `
            -MetadataName $selfCalloutAuthProviderName
        $externalCredentialExistedBeforeCore = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "ExternalCredential" `
            -MetadataName $selfCalloutExternalCredentialName
        $namedCredentialExistedBeforeCore = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "NamedCredential" `
            -MetadataName $selfCalloutNamedCredentialName
        $adminPermissionSetExistedBeforeCore = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "PermissionSet" `
            -MetadataName $adminPermissionSetName

        if (
            -not $ResumeSelfCalloutSetup -and
            (
                $authProviderExistedBeforeCore -or
                $externalCredentialExistedBeforeCore -or
                $namedCredentialExistedBeforeCore -or
                $adminPermissionSetExistedBeforeCore
            )
        ) {
            Write-CompletionState -State "SELF_CALLOUT_RESUME_REQUIRED" -Message "A self-callout Auth Provider, External Credential, Named Credential or Admin permission set already exists. The helper will not redeploy the core manifest because that could replace subscriber Auth Provider consumer configuration, the My Domain URL or the callout-enabled state. Review the existing metadata, then rerun with -ResumeSelfCalloutSetup to skip existing components and deploy only safe missing dependencies. Exit code: 25."
            $scriptExitCode = 25
            break deploymentGate
        }

        if ($ResumeSelfCalloutSetup) {
            if (
                -not $authProviderExistedBeforeCore -and
                -not $externalCredentialExistedBeforeCore -and
                -not $namedCredentialExistedBeforeCore -and
                -not $adminPermissionSetExistedBeforeCore
            ) {
                Write-CompletionState -State "SELF_CALLOUT_RESUME_REQUIRED" -Message "Resume mode found no existing self-callout bootstrap members. Rerun without -ResumeSelfCalloutSetup to use the dependency-safe first-bootstrap sequence. Exit code: 25."
                $scriptExitCode = 25
                break deploymentGate
            }
            Write-CompletionState -State "CORE_DEPLOY_SKIPPED" -Message "Resume mode skipped the core manifest and temporary External Credential overlay so subscriber Auth Provider consumer configuration, the self-callout URL and callout enablement are not source-overlaid. Existing self-callout metadata will be verified before the helper advances."
            Invoke-ResumeSourceDevelopmentDependencyBootstrap `
                -AuthProviderExists $authProviderExistedBeforeCore `
                -ExternalCredentialExists $externalCredentialExistedBeforeCore `
                -NamedCredentialExists $namedCredentialExistedBeforeCore `
                -AdminPermissionSetExists $adminPermissionSetExistedBeforeCore
        }
        else {
            Invoke-SourceDevelopmentDependencyBootstrap
            Write-CompletionState -State "CORE_DEPLOYED" -Message "The dependency-safe core and source-development self-callout dependency bundle were deployed. The tracked managed External Credential remained unbound; only the temporary compile representation referenced the subscriber-owned Auth Provider. Subscriber OAuth configuration, manual Admin assignment and authentication were not completed."
        }

        $authProviderExists = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "AuthProvider" `
            -MetadataName $selfCalloutAuthProviderName

        if (-not $authProviderExists) {
            Write-CompletionState -State "SELF_CALLOUT_SETUP_REQUIRED" -Message "Source-development AuthProvider:$selfCalloutAuthProviderName was not found in the target org. This is a source-development dependency defect. Verify the first clean helper path and rerun; do not infer managed-package ownership. Exit code: 20."
            $scriptExitCode = 20
            break deploymentGate
        }

        $externalCredentialExists = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "ExternalCredential" `
            -MetadataName $selfCalloutExternalCredentialName

        if (-not $externalCredentialExists) {
            Write-CompletionState -State "SELF_CALLOUT_SETUP_REQUIRED" -Message "Source-development ExternalCredential:$selfCalloutExternalCredentialName was not found in the target org. This is a source-development dependency defect. Verify the first clean helper path and rerun; do not source-overlay an existing configured credential. Exit code: 20."
            $scriptExitCode = 20
            break deploymentGate
        }

        $namedCredentialExists = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "NamedCredential" `
            -MetadataName $selfCalloutNamedCredentialName

        if (-not $namedCredentialExists) {
            Write-CompletionState -State "NAMED_CREDENTIAL_REQUIRED" -Message "Source-development NamedCredential:$selfCalloutNamedCredentialName was not found in the target org. This is a source-development dependency defect. Verify the first clean helper path and rerun; do not source-overlay an existing configured credential. Exit code: 21."
            $scriptExitCode = 21
            break deploymentGate
        }

        $adminPermissionSetExists = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "PermissionSet" `
            -MetadataName $adminPermissionSetName

        if (-not $adminPermissionSetExists) {
            Write-CompletionState -State "ADMIN_PERMISSION_SET_REQUIRED" -Message "Source-development PermissionSet:$adminPermissionSetName was not found in the target org. This is a source-development dependency defect. Verify the first clean helper path and rerun. Exit code: 22."
            $scriptExitCode = 22
            break deploymentGate
        }

        $externalClientAppExists = Test-SfMetadataMemberExists `
            -TargetOrgAlias $TargetOrg `
            -MetadataType "ExternalClientApplication" `
            -MetadataName $selfCalloutExternalClientAppName

        if (-not $externalClientAppExists) {
            Write-CompletionState -State "SELF_CALLOUT_SETUP_REQUIRED" -Message "Create and configure subscriber-specific ExternalClientApplication:$selfCalloutExternalClientAppName in Salesforce Setup, complete its OAuth settings and callback, then rerun with -ResumeSelfCalloutSetup. Save the External Client App Consumer Key / Consumer Secret as Client ID / Client Secret on External Auth Identity Provider:Security_Observatory_Self_EAIP. Metadata presence is never readiness proof. Exit code: 20."
            $scriptExitCode = 20
            break deploymentGate
        }

        if (-not $SelfCalloutPrincipalExists) {
            Write-CompletionState -State "SELF_CALLOUT_PRINCIPAL_REQUIRED" -Message "Complete the subscriber External Client App OAuth settings, callback and Client ID / Client Secret configuration on External Auth Identity Provider:Security_Observatory_Self_EAIP using the External Client App Consumer Key / Consumer Secret, confirm packaged principal $selfCalloutPrincipalReference exists, replace the packaged .invalid Named Credential URL with this org's My Domain base URL, and enable callouts only after the OAuth chain is ready. Then rerun with -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists. Exit code: 22."
            $scriptExitCode = 22
            break deploymentGate
        }

        if (-not $AdminPrincipalReady) {
            Write-CompletionState -State "PRINCIPAL_AUTH_REQUIRED" -Message "Manually assign $adminPermissionSetName only to the intended Admin user, then authenticate $selfCalloutPrincipalReference. The Admin permission set carries the exact self-callout principal grant; Finance and Viewer carry none. This helper never assigns any permission set automatically. Then rerun with -ResumeSelfCalloutSetup -SelfCalloutPrincipalExists -AdminPrincipalReady. Exit code: 23."
            $scriptExitCode = 23
            break deploymentGate
        }

        Assert-SecurityObservatoryCriticalFieldVisibility -TargetOrgAlias $TargetOrg

        Invoke-SfCommand -Operation "Security_Observatory_All Apex validation" -Arguments @(
            "apex",
            "run",
            "test",
            "--target-org",
            $TargetOrg,
            "--suite-names",
            "Security_Observatory_All",
            "--result-format",
            "human",
            "--code-coverage",
            "--wait",
            "$WaitMinutes"
        )

        Write-CompletionState -State "TOOLING_SMOKE_REQUIRED" -Message "Run the documented Tooling-backed scanner smoke in docs/setup/clean-org-install.md. Metadata presence and Apex tests do not prove runtime self-callout authentication. Exit code: 24."
        $scriptExitCode = 24
    } while ($false)
}
catch {
    Write-Host ""
    Write-Host "Unexpected deployment helper failure." -ForegroundColor Red
    Write-Host "Salesforce CLI operation or response validation failed: $script:LastSfOperation." -ForegroundColor Red
    Write-Host "Exit code: 1." -ForegroundColor Red
    $scriptExitCode = 1
}
finally {
    Pop-Location
}

exit $scriptExitCode
