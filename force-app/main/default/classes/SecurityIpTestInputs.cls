@IsTest
public class SecurityIpTestInputs {
    // Deliberate source-input constants only. See scripts/fixtures/README-ip-inputs.md.
    public static final String IPV4 = '203.0.113.77';
    public static final String IPV6 = '2001:db8:85a3::8a2e:370:7334';
    public static final String FULL_IPV6 = '2001:db8:0:0:0:0:2:1';
    public static final String MAPPED_IPV6 = '::ffff:203.0.113.77';
    public static final String NAT64_IPV6 = '64:ff9b::203.0.113.77';
    public static final String SCOPED_IPV6 = '2001:db8::77%eth0';

    public static final String MAPPED_ZERO_IPV6 = '::ffff:0:203.0.113.77';
    public static final String LOOPBACK = '127.0.0.1';
    public static final String SHORT_IPV6 = '2001:db8::1';
    public static final String IPV6_LOOPBACK = '::1';
    public static final String COMPRESSED_PAIR = '1::1';

    public static final String ALL_ALPHA_IPV6 = '2001:db8::beef';
    public static final String MIXED_IPV6 = '2001:db8::ca9e';
    public static final String LINK_LOCAL_IPV6 = 'fe80::dead';

    // Generated mirror of ip-behaviour-matrix.json; structural parity is mandatory.
    public static Map<String, Object> behaviourMatrix() {
        return (Map<String, Object>) JSON.deserializeUntyped(
            '{"addresses":["IPV4","IPV6","SHORT_IPV6","IPV6_LOOPBACK","COMPRESSED_PAIR","MAPPED_IPV6","ALL_ALPHA_IPV6","MIXED_IPV6","FULL_IPV6","LINK_LOCAL_IPV6"],"left":[""," ",",","=","\\"","\'","/","(","[",":","x","9","ip:","sourceIp:","Origin:"],"right":[""," ",",",".",")","]","\\"",":443",":token","/","\\n","z","a","f","9","0","_","abc","_suffix"],"sentences":["Blocked traffic from ip:{SHORT_IPV6} on Tuesday","Origin:{SHORT_IPV6}","sourceIp:{IPV6}","Client={IPV4}","addr{IPV4}","foo{SHORT_IPV6}","address={SHORT_IPV6}","\\"source\\":\\"{SHORT_IPV6}\\"","https://[{SHORT_IPV6}]/","foo:{SHORT_IPV6}"],"preserveVersionPrefixes":["package version ","version ","Fortmilo version ","Security Observatory version ","Fixed in package version "],"machineKeyParts":[["SBS_OFFICIAL_2025","AC-1"],["SBS_2024","CA-2"],["registry_abc","def-1"],["SBS_V0_4_0_M1","SBS-ACS-004"],["SBS_OUTCOME_FANOUT","A"]],"exactCases":[{"id":"N1_IPV6_TRAILING_Z","input":"{IPV6}z","expected":"[redacted]z"},{"id":"N1_IPV6_TRAILING_ABC","input":"{SHORT_IPV6}abc","expected":"[redacted]abc"},{"id":"N1_IPV6_TRAILING_UNDERSCORE","input":"{SHORT_IPV6}_suffix","expected":"[redacted]_suffix"},{"id":"N1_MAPPED_IPV6_TRAILING_Z","input":"{NAT64_IPV6}z","expected":"[redacted]z"},{"id":"N2_IPV4_779","input":"{IPV4}9","expected":"[redacted]9"},{"id":"N2_IPV4_770","input":"{IPV4}0","expected":"[redacted]0"},{"id":"N2_MAPPED_IPV4_779","input":"{NAT64_IPV6}9","expected":"[redacted]9"},{"id":"N3_BRACKETED_IPV4","input":"[{IPV4}]","expected":"[redacted]"},{"id":"PERSIST_IPV6_TRAILING_Z","input":"Blocked ip:{IPV6}z","expected":"Blocked ip:[redacted]z"},{"id":"PERSIST_IPV4_TRAILING_9","input":"Counter {IPV4}9","expected":"Counter [redacted]9"},{"id":"IPV6_RIGHT_a","input":"{IPV6}a","expected":"[redacted]a"},{"id":"IPV6_RIGHT_f","input":"{IPV6}f","expected":"[redacted]f"},{"id":"IPV6_RIGHT_9","input":"{IPV6}9","expected":"[redacted]9"},{"id":"IPV6_RIGHT_0","input":"{IPV6}0","expected":"[redacted]0"},{"id":"IPV6_RIGHT__","input":"{IPV6}_","expected":"[redacted]_"},{"id":"IPV6_RIGHT_abc","input":"{IPV6}abc","expected":"[redacted]abc"},{"id":"IPV6_RIGHT__suffix","input":"{IPV6}_suffix","expected":"[redacted]_suffix"},{"id":"IPV4_RIGHT_z","input":"{IPV4}z","expected":"[redacted]z"},{"id":"IPV4_RIGHT_a","input":"{IPV4}a","expected":"[redacted]a"},{"id":"IPV4_RIGHT_f","input":"{IPV4}f","expected":"[redacted]f"},{"id":"IPV4_RIGHT__","input":"{IPV4}_","expected":"[redacted]_"},{"id":"IPV4_RIGHT_abc","input":"{IPV4}abc","expected":"[redacted]abc"},{"id":"IPV4_RIGHT__suffix","input":"{IPV4}_suffix","expected":"[redacted]_suffix"},{"id":"NAT64_IPV6_RIGHT_a","input":"{NAT64_IPV6}a","expected":"[redacted]a"},{"id":"NAT64_IPV6_RIGHT_f","input":"{NAT64_IPV6}f","expected":"[redacted]f"},{"id":"NAT64_IPV6_RIGHT_0","input":"{NAT64_IPV6}0","expected":"[redacted]0"},{"id":"NAT64_IPV6_RIGHT__","input":"{NAT64_IPV6}_","expected":"[redacted]_"},{"id":"NAT64_IPV6_RIGHT_abc","input":"{NAT64_IPV6}abc","expected":"[redacted]abc"},{"id":"NAT64_IPV6_RIGHT__suffix","input":"{NAT64_IPV6}_suffix","expected":"[redacted]_suffix"},{"id":"SHORT_HEX_SUFFIX_a","input":"{SHORT_IPV6}a","expected":"[redacted]a"},{"id":"SHORT_HEX_SUFFIX_f","input":"{SHORT_IPV6}f","expected":"[redacted]f"},{"id":"SHORT_HEX_SUFFIX_abc","input":"{SHORT_IPV6}abc","expected":"[redacted]abc"},{"id":"SHORT_VALID_DIGIT","input":"{SHORT_IPV6}9","expected":"[redacted]"},{"id":"H1_BEEF","input":"{ALL_ALPHA_IPV6}","expected":"[redacted]"},{"id":"H1_BEEF_X","input":"{ALL_ALPHA_IPV6}x","expected":"[redacted]x"},{"id":"H1_BEEF_SUFFIX","input":"{ALL_ALPHA_IPV6}_suffix","expected":"[redacted]_suffix"},{"id":"H1_DEAD_ZONE","input":"{LINK_LOCAL_IPV6}_zone","expected":"[redacted]_zone"},{"id":"H1_CAFE","input":"{ALPHA_PAIR}","expected":"[redacted]"},{"id":"H1_CAFE_Z","input":"{ALPHA_PAIR}z","expected":"[redacted]z"},{"id":"H1_ABCD_ABCD","input":"{ALPHA_SHORT}","expected":"[redacted]"},{"id":"H1_ABCD_ABCD_Z","input":"{ALPHA_SHORT}z","expected":"[redacted]z"},{"id":"H1_REVIEW_CAFE9","input":"Review: attacker at {CAFE9} retried","expected":"Review: attacker at [redacted]9 retried"},{"id":"H1_BLOCKED_BEEF","input":"Blocked {ALL_ALPHA_IPV6}_source","expected":"Blocked [redacted]_source"},{"id":"H1_SOURCEIP_BEEF","input":"sourceIp:{ALL_ALPHA_IPV6}x","expected":"sourceIp:[redacted]x"},{"id":"H1_CLIENTIP_ABCD","input":"clientIp={ALPHA_ABCD}_1","expected":"clientIp=[redacted]_1"},{"id":"H1_ORIGIN_DEAD","input":"Origin:{LINK_LOCAL_IPV6}_zone","expected":"Origin:[redacted]_zone"}],"benignWordContexts":["SourceIp field name","Version 1.0.3 at 2026-09-05T12:30:00Z","label abc:def"],"derivedAddressParts":{"ALPHA_PAIR":["dead","beef","","cafe"],"ALPHA_SHORT":["abcd","","abcd"],"CAFE9":["2001","db8","","cafe9"],"ALPHA_ABCD":["2001","db8","","abcd"]},"legacyMachineTokens":["current-not-fallback::CURRENT-001","resolver-current-v2::CURRENT-001","dashboard-copied::SBS-SECCONF-002","dashboard-stamped::SBS-ACS-004","dashboard-empty-current::CURRENT-001","dashboard-mismatch-current::CURRENT-001","dashboard-unavailable::STAMPED-001","resolver-current-native::CURRENT-001","resolver-stamped-v1::STAMPED-001","resolver-fallback-current::CURRENT-ONLY","resolver-unresolved::RESOLVED-001","resolver-missing-outcome::NO-OUTCOME-001","resolver-unavailable::UNAVAILABLE-001"],"sourceSyntaxContexts":["current-not-fallback::CURRENT-001","resolver-current-v2::CURRENT-001","[regex]::Escape(value)","[System.IO.Path]::DirectorySeparatorChar","SBS_V0_4_0_M1::SBS-ACS-001","dashboard-copied::SBS-SECCONF-002","dashboard-stamped::SBS-ACS-004","dashboard-empty-current::CURRENT-001","dashboard-mismatch-current::CURRENT-001","dashboard-unavailable::STAMPED-001","resolver-current-native::CURRENT-001","resolver-stamped-v1::STAMPED-001","resolver-fallback-current::CURRENT-ONLY","resolver-unresolved::RESOLVED-001","resolver-missing-outcome::NO-OUTCOME-001","resolver-unavailable::UNAVAILABLE-001","[Console]::Error.WriteLine($message.Trim())"],"provenanceCases":[{"id":"SBS_ABCD_ABCD","prefix":"SBS_","parts":["abcd","","abcd"],"expected":"SBS_[redacted]"},{"id":"REGISTRY_BEEF_CAFE","prefix":"registry_","parts":["beef","","cafe"],"expected":"registry_[redacted]"},{"id":"SBS_2001_1","prefix":"SBS_","parts":["2001","","1"],"expected":"SBS_[redacted]"},{"id":"SBS_FE80_1","prefix":"SBS_","parts":["fe80","","1"],"expected":"SBS_[redacted]"},{"id":"SBS_2024","prefix":"SBS_","parts":["2024","","CA-2"],"expected":"SBS_[redacted]-2"}],"forgeryCases":[{"id":"SBS_ABCD_ABCD","registry":"SBS_abcd","control":"abcd","expected":"SBS_[redacted]"},{"id":"REGISTRY_BEEF_CAFE","registry":"registry_beef","control":"cafe","expected":"registry_[redacted]"},{"id":"SBS_FE80_1","registry":"SBS_fe80","control":"1","expected":"SBS_[redacted]"},{"id":"SBS_2001_DB8","registry":"SBS_2001","control":"db8","expected":"SBS_[redacted]"},{"id":"SBS_FE80_DEAD","registry":"SBS_fe80","control":"dead","expected":"SBS_[redacted]"},{"id":"SBS_2001_DB8_CAFE","registry":"SBS_2001","control":"db8_cafe","expected":"SBS_[redacted]_cafe"}],"overlapCases":[{"id":"BLOCKED_255ABC","octets":[203,0,113,255],"after":" retried","expected":"Blocked [redacted][redacted] retried","suffixParts":["abc","","1"],"beforeParts":["Blocked "]},{"id":"255ABC","octets":[203,0,113,255],"after":"","expected":"[redacted][redacted]","suffixParts":["abc","","1"],"beforeParts":[""]},{"id":"199F","octets":[127,0,0,199],"after":"","expected":"127.0.0.[redacted]","suffixParts":["f","",""],"beforeParts":[""]},{"id":"N2_779","octets":[203,0,113,779],"after":"","expected":"[redacted]9","suffixParts":[""],"beforeParts":[""]},{"id":"N2_770","octets":[203,0,113,770],"after":"","expected":"[redacted]0","suffixParts":[""],"beforeParts":[""]},{"id":"NAT64_779","octets":[203,0,113,779],"after":"","expected":"[redacted]9","suffixParts":[""],"beforeParts":["64","ff9b","",""]},{"id":"N3_BRACKET","octets":[203,0,113,77],"after":"]","expected":"[redacted]","suffixParts":[""],"beforeParts":["["]}]}'
        );
    }
    public static Map<String, String> matrixAddresses() {
        return new Map<String, String>{
            'IPV4' => IPV4,
            'IPV6' => IPV6,
            'FULL_IPV6' => FULL_IPV6,
            'MAPPED_IPV6' => MAPPED_IPV6,
            'NAT64_IPV6' => NAT64_IPV6,
            'SCOPED_IPV6' => SCOPED_IPV6,
            'MAPPED_ZERO_IPV6' => MAPPED_ZERO_IPV6,
            'LOOPBACK' => LOOPBACK,
            'SHORT_IPV6' => SHORT_IPV6,
            'IPV6_LOOPBACK' => IPV6_LOOPBACK,
            'COMPRESSED_PAIR' => COMPRESSED_PAIR,
            'ALL_ALPHA_IPV6' => ALL_ALPHA_IPV6,
            'MIXED_IPV6' => MIXED_IPV6,
            'LINK_LOCAL_IPV6' => LINK_LOCAL_IPV6,
            'ALPHA_PAIR' => String.join(
                new List<String>{ 'dead', 'beef', '', 'cafe' },
                ':'
            ),
            'ALPHA_SHORT' => String.join(
                new List<String>{ 'abcd', '', 'abcd' },
                ':'
            ),
            'CAFE9' => String.join(
                new List<String>{ '2001', 'db8', '', 'cafe9' },
                ':'
            ),
            'ALPHA_ABCD' => String.join(
                new List<String>{ '2001', 'db8', '', 'abcd' },
                ':'
            )
        };
    }

    public static String pair() {
        return IPV4 + ' / ' + IPV6;
    }

    public static void assertAbsent(Object output) {
        String text = JSON.serialize(output);
        System.assert(
            !text.contains(IPV4),
            'Raw IPv4 survived the output boundary.'
        );
        System.assert(
            !text.contains(IPV6),
            'Raw IPv6 survived the output boundary.'
        );
        System.assert(
            !text.contains('203.0.113'),
            'IPv4 address fragment survived.'
        );
        System.assert(
            !text.contains('85a3'),
            'IPv6 address fragment survived.'
        );
        System.assert(
            !text.contains('8a2e'),
            'IPv6 address fragment survived.'
        );
    }
}
