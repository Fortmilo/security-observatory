public inherited sharing class SecuritySbsCoverageDerivationService {
    private static final String STATUS_RISK_EVIDENCE = 'Risk evidence';
    private static final String STATUS_NO_RISK_EVIDENCE = 'No risk evidence surfaced';
    private static final String STATUS_UNKNOWN_ERROR = 'Unknown/Error';
    private static final String STATUS_NOT_ASSESSED = 'Not assessed';

    public class CoverageDerivation {
        public String resolverStatusKey;
        public String overlayMode;
        public String registryKey;
        public String registryVersionLabel;
        public Datetime registryLoadedAt;
        public Integer mappingRevision;
        public Boolean catalogueBacked;
        public Boolean legacyOrPreCatalogue;
        public Integer officialControlCount;
        public Integer partialEvidenceControlCount;
        public Integer manualRequiredControlCount;
        public Integer notCoveredControlCount;
        public Boolean coverageCountsReconcile;
        public Integer assessedControlCountN;
        public Integer totalControlCountM;
        public Integer notAssessedControlCount;
        public Integer riskEvidenceControlCount;
        public Integer noRiskEvidenceSurfacedControlCount;
        public Integer unknownErrorControlCount;
        public Integer unresolvedOutcomeCount;
        public Integer missingOutcomeCount;
        public String limitation;
        public String degradedReason;
        public Boolean derivationAvailable;
    }

    public static CoverageDerivation deriveForScanId(Id scanId) {
        return deriveFromResolution(
            SecuritySbsStampedResolverService.resolveForScanId(scanId)
        );
    }

    @TestVisible
    private static CoverageDerivation deriveFromResolution(
        SecuritySbsStampedResolverService.Resolution resolution
    ) {
        CoverageDerivation result = initialiseResult(resolution);
        if (resolution == null) {
            result.degradedReason = SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE;
            result.limitation = 'SBS coverage derivation could not resolve selected-scan context.';
            return result;
        }

        Set<String> controlKeys = collectControlKeys(resolution.controls);
        deriveRetainedDispositionCounts(
            result,
            resolution.outcomes,
            controlKeys
        );
        result.unresolvedOutcomeCount = countUnresolvedOutcomes(
            resolution.outcomes,
            controlKeys
        );

        if (
            resolution.resolverStatusKey ==
            SecuritySbsStampedResolverService.STATUS_NATIVE_ONLY
        ) {
            applyZeroNormalCounts(result);
            result.degradedReason = resolution.resolverStatusKey;
            return result;
        }

        if (
            resolution.resolverStatusKey ==
            SecuritySbsStampedResolverService.STATUS_REGISTRY_EMPTY
        ) {
            applyZeroNormalCounts(result);
            result.degradedReason = resolution.resolverStatusKey;
            return result;
        }

        if (
            resolution.resolverStatusKey !=
            SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE
        ) {
            result.missingOutcomeCount = countMissingOutcomeMarkers(
                resolution.missingOutcomeMarkers
            );
            result.degradedReason = resolution.resolverStatusKey;
            return result;
        }

        deriveAvailableCounts(result, resolution, controlKeys);
        result.derivationAvailable =
            result.legacyOrPreCatalogue != true &&
            result.coverageCountsReconcile == true;
        result.degradedReason = null;
        return result;
    }

    private static CoverageDerivation initialiseResult(
        SecuritySbsStampedResolverService.Resolution resolution
    ) {
        CoverageDerivation result = new CoverageDerivation();
        result.resolverStatusKey = resolution == null
            ? SecuritySbsStampedResolverService.STATUS_RESOLVER_UNAVAILABLE
            : resolution.resolverStatusKey;
        result.overlayMode = resolution == null ? null : resolution.overlayMode;
        result.registryKey = resolution == null ? null : resolution.registryKey;
        result.registryVersionLabel = resolution == null
            ? null
            : resolution.registryVersionLabel;
        result.registryLoadedAt = resolution == null
            ? null
            : resolution.registryLoadedAt;
        result.mappingRevision = resolution == null
            ? null
            : resolution.mappingRevision;
        result.catalogueBacked =
            result.mappingRevision != null &&
            result.mappingRevision > 0;
        result.legacyOrPreCatalogue = false;
        result.officialControlCount = 0;
        result.partialEvidenceControlCount = 0;
        result.manualRequiredControlCount = 0;
        result.notCoveredControlCount = 0;
        result.coverageCountsReconcile = false;
        result.limitation = resolution == null ? null : resolution.limitation;
        result.derivationAvailable = false;
        result.unresolvedOutcomeCount = 0;
        result.missingOutcomeCount = 0;
        return result;
    }

    private static void deriveRetainedDispositionCounts(
        CoverageDerivation result,
        List<SecuritySbsStampedResolverService.OutcomeDescriptor> outcomes,
        Set<String> stampedControlKeys
    ) {
        if (result == null) {
            return;
        }

        Set<String> countedControlKeys = new Set<String>();
        if (outcomes != null) {
            for (
                SecuritySbsStampedResolverService.OutcomeDescriptor outcome : outcomes
            ) {
                if (
                    outcome == null ||
                    String.isBlank(outcome.metricKey) ||
                    countedControlKeys.contains(outcome.metricKey)
                ) {
                    continue;
                }

                countedControlKeys.add(outcome.metricKey);
                if (
                    outcome.coverageStatus ==
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE
                ) {
                    result.partialEvidenceControlCount++;
                } else if (
                    outcome.coverageStatus ==
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED
                ) {
                    result.manualRequiredControlCount++;
                } else if (
                    outcome.coverageStatus ==
                    SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED
                ) {
                    result.notCoveredControlCount++;
                }
            }
        }

        result.officialControlCount = countedControlKeys.size();
        result.coverageCountsReconcile =
            result.officialControlCount > 0 &&
            result.partialEvidenceControlCount +
            result.manualRequiredControlCount + result.notCoveredControlCount ==
            result.officialControlCount;
        Boolean stampedControlCountMatches =
            stampedControlKeys != null &&
            stampedControlKeys.size() == result.officialControlCount;
        result.legacyOrPreCatalogue =
            result.resolverStatusKey ==
            SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE &&
            (result.catalogueBacked != true ||
            result.coverageCountsReconcile != true ||
            stampedControlCountMatches != true);
    }

    private static void deriveAvailableCounts(
        CoverageDerivation result,
        SecuritySbsStampedResolverService.Resolution resolution,
        Set<String> controlKeys
    ) {
        Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor> outcomesByControlKey = indexInScopeOutcomes(
            resolution.outcomes,
            controlKeys
        );

        result.totalControlCountM = controlKeys.size();
        result.riskEvidenceControlCount = 0;
        result.noRiskEvidenceSurfacedControlCount = 0;
        result.unknownErrorControlCount = 0;
        result.notAssessedControlCount = 0;
        result.missingOutcomeCount = 0;

        for (String controlKey : controlKeys) {
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome = outcomesByControlKey.get(
                controlKey
            );
            String outcomeStatus = outcome == null
                ? STATUS_UNKNOWN_ERROR
                : normaliseOutcomeStatus(outcome.outcomeStatus);

            if (
                outcome == null ||
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL
            ) {
                result.missingOutcomeCount++;
            }

            if (outcomeStatus == STATUS_RISK_EVIDENCE) {
                result.riskEvidenceControlCount++;
            } else if (outcomeStatus == STATUS_NO_RISK_EVIDENCE) {
                result.noRiskEvidenceSurfacedControlCount++;
            } else if (outcomeStatus == STATUS_NOT_ASSESSED) {
                result.notAssessedControlCount++;
            } else {
                result.unknownErrorControlCount++;
            }
        }

        result.assessedControlCountN =
            result.riskEvidenceControlCount +
            result.noRiskEvidenceSurfacedControlCount +
            result.unknownErrorControlCount;
    }

    private static Set<String> collectControlKeys(
        List<SecuritySbsStampedResolverService.ControlDescriptor> controls
    ) {
        Set<String> controlKeys = new Set<String>();
        if (controls == null) {
            return controlKeys;
        }

        for (
            SecuritySbsStampedResolverService.ControlDescriptor control : controls
        ) {
            if (control != null && !String.isBlank(control.controlKey)) {
                controlKeys.add(control.controlKey);
            }
        }
        return controlKeys;
    }

    private static Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor> indexInScopeOutcomes(
        List<SecuritySbsStampedResolverService.OutcomeDescriptor> outcomes,
        Set<String> controlKeys
    ) {
        Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor> outcomesByControlKey = new Map<String, SecuritySbsStampedResolverService.OutcomeDescriptor>();
        if (outcomes == null || controlKeys == null || controlKeys.isEmpty()) {
            return outcomesByControlKey;
        }

        for (
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome : outcomes
        ) {
            if (
                outcome == null ||
                String.isBlank(outcome.metricKey) ||
                !controlKeys.contains(outcome.metricKey) ||
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION ||
                outcomesByControlKey.containsKey(outcome.metricKey)
            ) {
                continue;
            }
            outcomesByControlKey.put(outcome.metricKey, outcome);
        }
        return outcomesByControlKey;
    }

    private static Integer countUnresolvedOutcomes(
        List<SecuritySbsStampedResolverService.OutcomeDescriptor> outcomes,
        Set<String> controlKeys
    ) {
        Set<String> unresolvedKeys = new Set<String>();
        if (outcomes == null) {
            return 0;
        }

        for (
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome : outcomes
        ) {
            if (outcome == null || String.isBlank(outcome.metricKey)) {
                continue;
            }

            if (
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_UNRESOLVED_FOR_VERSION ||
                controlKeys == null ||
                !controlKeys.contains(outcome.metricKey)
            ) {
                unresolvedKeys.add(outcome.metricKey);
            }
        }
        return unresolvedKeys.size();
    }

    private static Integer countMissingOutcomeMarkers(
        List<SecuritySbsStampedResolverService.OutcomeDescriptor> missingMarkers
    ) {
        Set<String> missingKeys = new Set<String>();
        if (missingMarkers == null) {
            return 0;
        }

        for (
            SecuritySbsStampedResolverService.OutcomeDescriptor marker : missingMarkers
        ) {
            if (marker != null && !String.isBlank(marker.metricKey)) {
                missingKeys.add(marker.metricKey);
            }
        }
        return missingKeys.size();
    }

    private static void applyZeroNormalCounts(CoverageDerivation result) {
        result.assessedControlCountN = 0;
        result.totalControlCountM = 0;
        result.notAssessedControlCount = 0;
        result.riskEvidenceControlCount = 0;
        result.noRiskEvidenceSurfacedControlCount = 0;
        result.unknownErrorControlCount = 0;
        result.missingOutcomeCount = 0;
    }

    private static String normaliseOutcomeStatus(String status) {
        if (status == STATUS_RISK_EVIDENCE) {
            return STATUS_RISK_EVIDENCE;
        }
        if (status == STATUS_NO_RISK_EVIDENCE) {
            return STATUS_NO_RISK_EVIDENCE;
        }
        if (status == STATUS_NOT_ASSESSED) {
            return STATUS_NOT_ASSESSED;
        }
        return STATUS_UNKNOWN_ERROR;
    }
}
