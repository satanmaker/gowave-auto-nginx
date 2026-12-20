#!/usr/bin/env python3
"""Unified CI Test Runner for GoWave Auto NGINX.
Manages 5 distinct test suites (nonroot, root, integration, services, systemd),
enforces strict EUID privilege boundaries, and provides completeness validation.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import importlib
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

SUITES = {
    "nonroot": (
        "test_os_detection.TestOSDetection",
        "test_preflight.TestPreflightInputs",
        "test_preflight.TestNodeEnvironmentContract",
        "test_preflight.TestNodePayloadContract",
        "test_preflight.TestPreflightProxyRefusal",
        "test_preflight.TestPreflightDocumentation",
        "test_preflight.TestHysteria2PreflightAndHealth",
        "test_readme.TestReadme",
        "test_readme.TestThePinsAreTheDocumentedOnes",
        "test_agents_map.TestAgentsArchitectureMap",
        "test_test_map.TestTestMap",
        "test_readme.TestTheResultSectionsStayPaired",
        "test_failure_report.TestFailureReport",
        "test_deployment_state.TestDeploymentState",
        "test_deployment_state.TestDeploymentDraftCli",
        "test_security_report.TestHostReport",
        "test_security_report.TestHostReportWiring",
        "test_security_report.TestSecurityReport",
        "test_security_report.TestAggregateNodeReports",
        "test_security_report.TestStoreNodeSecurityReport",
        "test_firewall.FirewallImageTests",
        "test_firewall.FirewallTransactionTests",
        "test_firewall.FirewallEffectiveTests",
        "test_firewall.StreamedNodeParityTests",
        "test_fail2ban.TestFail2banJail",
        "test_apt_updates.TestUnattendedUpdates",
        "test_dot_policy.TestDotPolicy",
        "test_dot_policy.TestDotFailureModes",
        "test_dot_policy.TestDotPolicyWrapper",
        "test_dot_policy.TestDotPolicyDocumentation",
        "test_template_compat.TestFamilyParsing",
        "test_template_compat.TestFailureAttribution",
        "test_template_compat.TestRestoreImage",
        "test_template_compat.TestRestoredDocument",
        "test_acme_retry.TestAcmeFailureClassification",
        "test_acme_retry.TestContactCorrectionDecision",
        "test_acme_retry.TestContactCorrectionRetry",
        "test_podman_ingress_matrix.TestNodeApiGaps",
        "test_podman_firewall_runtime.TestFirewallRuntimeCases",
        "test_podman_ingress_matrix.TestIpv6Mirror",
        "test_podman_ingress_matrix.TestDeclaredPolicy",
        "test_podman_ingress_matrix.TestReload",
        "test_podman_ingress_matrix.TestCaseDriver",
        "test_podman_ingress_matrix.TestCaseIdentity",
        "test_podman_ingress_matrix.TestIngressDocumentation",
        "test_security.TestSecurityModule",
        "test_panel_deployment.TestPanelDeployment",
        "test_panel_deployment.TestCredentialRestore",
        "test_panel_deployment.TestDomainChangeSnapshot",
        "test_panel_deployment.TestDomainChangeWiring",
        "test_panel_deployment.TestDomainChangeRefusesAnUndeterminedAddress",
        "test_reachability.TestReachabilityStages",
        "test_reachability.TestReachabilityClient",
        "test_reachability.TestReachabilityPrompt",
        "test_artifact_fetch.TestVerifiedArtifactFetch",
        "test_artifact_fetch.TestPinnedInstallerHosts",
        "test_artifact_fetch.TestPanelAssetVerification",
        "test_node_integration.TestNodeIntegration",
        "test_node_integration.TestNodeFirewallPolicy",
        "test_node_integration.TestNodePayloadBootstrap",
        "test_node_integration.TestLocalNodeIdempotency",
        "test_node_integration.TestPinnedNodeInstaller",
        "test_node_integration.TestPinnedXrayCore",
        "test_node_integration.TestNodeInstallerRetry",
        "test_node_integration.TestRemoteNodeInstallerRetry",
        "test_node_integration.TestNodeReapply",
        "test_node_integration.TestNodeDeployHookOwnership",
        "test_node_integration.TestNodeLineageSelection",
        "test_node_integration.TestNodeEdgeMigrationGate",
        "test_node_integration.TestSecurityReportCapture",
        "test_nginx_routing.TestNginxRouting",
        "test_nginx_routing.TestDomainOwnership",
        "test_migration.TestMigrationState",
        "test_migration.TestCoverCandidate",
        "test_migration.TestMigrationConfirmation",
        "test_migration.TestNodeEdgeMigration",
        "test_migration.TestMigrationWiring",
        "test_install_mode.TestInstallArgumentContract",
        "test_install_order.TestThePolicyIsLiveBeforeTheNode",
        "test_install_order.TestThePanelOnlyPathCreatesNoNode",
        "test_install_order.TestTheNodeAppliesItsPolicyFirst",
        "test_install_mode.TestPanelOnlyNginxRendering",
        "test_install_mode.TestInstallSourceContract",
        "test_install_mode.TestInstallProvisioning",
        "test_install_mode.TestNodeSquadProvisioning",
        "test_cleanup_guard.TestCleanupRefusesForeignTargets",
        "test_backup_path_injection.TestBackupPathsAreArguments",
        "test_hosts_block_json.TestHostsBlockReportIsJSON",
        "test_secret_scan_coverage.TestShortPasswordIsScanned",
        "test_argv_probe_short_secret.TestShortSecretEncodingsAreScanned",
        "test_redacted_writer_link.TestRedactedWriterRefusesALink",
        "test_install_mode.TestLocalNodeOrder",
        "test_install_mode.TestLocalNodeStepOrder",
        "test_install_mode.TestSquadReuse",
        "test_install_mode.TestPanelOnlyHealthAndStatus",
        "test_podman_mutation_baseline.TestDriverScriptText",
        "test_node_integration.TestNoDeadDeployHookCleanup",
        "test_node_integration.TestMtlsVerifierPublishesItsVerdict",
        "test_podman_traffic.TestMihomoSelectionIsTheOneThatCarries",
        "test_podman_images.TestARegistryAnsweringBadJSONIsAnError",
        "test_podman_multi_node.TestHttpProbeReportsRatherThanRaises",
        "test_podman_dot_policy.TestRefusedStepCarriesItsStderr",
        "test_podman_dot_policy.TestChainIsClosedWhenOpeningFails",
        "test_live_vps_strace.TestStreamedParserAgreesWithTheLocalOne",
        "test_podman_multi_node.TestDataPlaneBlockOrder",
        "test_ci_isolation.TestAWorkflowWithTheYamlSuffixIsReadToo",
        "test_podman_client_image.TestPinnedVersionIsExact",
        "test_fixture_echo.TestEchoFixtureReportsTheSni",
        "test_fixture_dns.TestABadRecordValueDoesNotEndTheLoop",
        "test_podman_lock_cases.TestLockLossReleasesOnFailure",
        "test_podman_vision.TestVisionUnitArtifacts",
        "test_podman_subscriptions.TestStubPanelOwnsItsDirectory",
        "test_podman_multi_node.TestSuiteOrderRoots",
        "test_node_integration.TestFloatingInstallerTempFile",
        "test_node_integration.TestDefaultInstallerIsDigestVerified",
        "test_node_rollback_intent.TestIntentRecordLetsCompensationRemoveACreatedPath",
        "test_node_journal_reconcile.TestReconcileRefusesAnUncoveredTransaction",
        "test_deploy_hook_sibling.TestDeployHookSiblingIsNeverExecutable",
        "test_panel_env_atomic.TestPanelEnvIsPublishedAtomically",
        "test_rollback_removes_created.TestRollbackRemovesWhatTheTransactionCreated",
        "test_backup_required_members.TestBackupRefusesAMissingRequiredMember",
        "test_backup_required_members.TestRestoreKeepsTheBootstrapVhost",
        "test_node_integration.TestInstallerPinTable",
        "test_podman_topology.TestLoopbackPortPublish",
        "test_podman_traffic.TestRevokedLogs",
        "test_podman_panel_only.TestCredentialKeyCountScript",
        "test_podman_negative_journal.TestTransportRefusalTokens",
        "test_podman_aio.TestPublishedGroupFacts",
        "test_podman_images.TestImageCommandsReadTheirLock",
        "test_podman_lock_cases.TestPostLockMarkerField",
        "test_podman_catalog.TestDivergenceGuardSwappedCounts",
        "test_install_mode.TestRootPrecondition",
        "test_install_mode.TestNodeRollbackArgumentContract",
        "test_wizard.TestDiagnosticsRefuseAMismatchedHostKey",
        "test_install_mode.TestRouterRefusesUnknownInput",
        "test_wizard.TestWizardCatalog",
        "test_wizard.TestVariantMenu",
        "test_wizard.TestHostnameValidation",
        "test_wizard.TestNodeNameValidation",
        "test_wizard.TestPlanRegistration",
        "test_wizard.TestCollectPlan",
        "test_wizard.TestCertificateBudget",
        "test_wizard.TestCertificatePreflight",
        "test_wizard.TestWizardEntry",
        "test_wizard.TestInteractiveMenu",
        "test_wizard.TestMenuActionStrictness",
        "test_wizard.TestRoutingQuestion",
        "test_wizard.TestPlanReview",
        "test_wizard.TestLocalNodeName",
        "test_wizard.TestNodeNameReader",
        "test_wizard.TestWizardDocumentation",
        "test_wizard.TestSSHReachability",
        "test_wizard.TestOnboardingOutcomes",
        "test_wizard.TestDeploymentDraftPersistence",
        "test_wizard.TestResumedCollection",
        "test_wizard.TestResumedOnboarding",
        "test_wizard.TestResumePanelReuse",
        "test_wizard.TestNodeRegistrationReadback",
        "test_wizard.TestInstallCompletionScreen",
        "test_wizard.TestSelectiveRetry",
        "test_wizard.TestPanelApiVerification",
        "test_wizard.TestCertificateConsentScope",
        "test_wizard.TestXtlsLabel",
        "test_wizard.TestCoverDomain",
        "test_wizard.TestNodeAddressResolution",
        "test_wizard.TestPanelNodeName",
        "test_wizard.TestPanelInventoryRead",
        "test_ssh_bootstrap.TestFingerprintConfirmation",
        "test_ssh_bootstrap.TestHostKeyScan",
        "test_ssh_bootstrap.TestBootstrapPayloads",
        "test_ssh_bootstrap.TestMachineBindingOnboarding",
        "test_ssh_bootstrap.TestPasswordHandling",
        "test_ssh_bootstrap.TestTimerGate",
        "test_ssh_bootstrap.TestStartAgentChecksItsOwnLoad",
        "test_ssh_bootstrap.TestStageBudgetsAreMeasured",
        "test_ssh_bootstrap.TestHeartbeatsDoNotExpire",
        "test_ssh_bootstrap.TestOnboardingLifecycle",
        "test_ssh_bootstrap.TestOnboardingOrder",
        "test_ssh_bootstrap.TestPromptStreams",
        "test_ssh_bootstrap.TestStageNotices",
        "test_geoip.TestCountryCodes",
        "test_geoip.TestCountryLookup",
        "test_geoip.TestCountryConfirmation",
        "test_geoip.TestCountryGate",
        "test_geoip.TestOnboardingCountry",
        "test_geoip.TestNodeCountryPersistence",
        "test_geoip.TestCountryScope",
        "test_terminology_guard.TestTerminologyGuard",
        "test_cascade.TestCascadeStateSchema",
        "test_cascade.TestCascadeGeodataAndSniffing",
        "test_cascade.TestCascadeTrunkServiceIdentity",
        "test_cascade.TestCascadeHostOwnershipAndReconciliation",
        "test_cascade.TestCascadeCompilerAndCoreRules",
        "test_cascade.TestCascadeCoreXrayValidation",
        "test_cascade.TestCascadeLabelsAndComposition",
        "test_cascade_lifecycle.TestCascadeRecovery",
        "test_cascade_lifecycle.TestCascadeCLI",
        "test_cascade_lifecycle.TestCascadeTransactions",
        "test_cascade_lifecycle.TestCascadeLifecycleGuards",
        "test_cascade_lifecycle.TestCascadeProbeStaging",
        "test_cascade_lifecycle.TestCascadeProbeAutomatic",
        "test_cascade_lifecycle.TestCascadeProbeSelection",
        "test_cascade_lifecycle.TestCascadeRecipientDecision",
        "test_cascade_wizard_backup.TestCascadeDeploymentDraft",
        "test_cascade_wizard_backup.TestCascadeWizard",
        "test_cascade_wizard_backup.TestCascadeBackupRestore",
        "test_cascade_wizard_backup.TestCascadeMenuTargets",
        "test_egress.TestEgressParsing",
        "test_egress.TestEgressMeasurement",
        "test_egress.TestEgressStateCompatibility",
        "test_nonroot_lint.TestNonrootLint",
        "test_nonroot_lint.TestShellFailurePaths",
        "test_backup_format_v1.TestBackupFormatV1",
        "test_backup_format_v1.TestIncompleteArchiveRejection",
        "test_release_artifacts.TestReleaseIsBoundToACleanCommit",
        "test_release_artifacts.TestReleaseArchiveIsReproducible",
        "test_runtime_distribution.TestRuntimeDistribution",
        "test_distribution_bootstrap.TestDistributionBootstrap",
        "test_distribution_bootstrap.TestIsolatedDelivery",
        "test_distribution_verification.TestDistributionVerification",
        "test_user_links.TestUserLinks",
        "test_podman_address.TestPodmanAddressOverride",
        "test_podman_acme_fixture.TestPodmanAcmeFixture",
        "test_podman_fixture_isolation.TestPodmanFixtureIsolation",
        "test_podman_client_trust.TestPodmanClientTrust",
        "test_podman_target_image.TestPodmanTargetImage",
        "test_podman_client_image.TestClientImageContract",
        "test_podman_client_image.TestClientArtifactInstaller",
        "test_podman_topology.TestPodmanTopology",
        "test_podman_topology.TestPanelOnlyTopology",
        "test_podman_argv_observer.TestStraceParsing",
        "test_podman_argv_observer.TestAcceptanceFixtures",
        "test_podman_argv_observer.TestObserverWiring",
        "test_podman_argv_observer.TestNodeAddIsTraced",
        "test_podman_argv_observer.TestArgvObserverCase",
        "test_podman_argv_observer.TestObserverDocumentation",
        "test_podman_aio.TestAioSuite",
        "test_podman_aio.TestHostsBlock",
        "test_podman_aio.TestAioVerificationCases",
        "test_podman_aio.TestPanelApiCases",
        "test_podman_aio.TestPanelSurfaceProbe",
        "test_podman_aio.TestPanelAuthNegativeCase",
        "test_podman_aio.TestPanelAuthNegativeProbe",
        "test_podman_aio.TestPanelApiClientCase",
        "test_podman_aio.TestPanelApiClientProbe",
        "test_podman_aio.TestPanelEnvValue",
        "test_podman_aio.TestRestartCase",
        "test_podman_aio.TestIdempotentCase",
        "test_podman_aio.TestNegativeCases",
        "test_podman_aio.TestVisionFailureCase",
        "test_podman_aio.TestFaultCases",
        "test_podman_aio.TestBackupStoreFullCase",
        "test_podman_aio.TestNginxConfigCase",
        "test_podman_aio.TestRestoreDeadlineCase",
        "test_podman_aio.TestInstalledVersionCases",
        "test_podman_aio.TestTlsSurfaceCase",
        "test_podman_aio.TestTlsCaBundleCase",
        "test_podman_aio.TestCoverCase",
        "test_podman_aio.TestHygieneCase",
        "test_podman_aio.TestHttpLogCase",
        "test_podman_aio.TestVhostHygieneProbe",
        "test_podman_aio.TestPreflightInputCase",
        "test_podman_aio.TestVisionRouteCase",
        "test_podman_aio.TestTlsPolicyParse",
        "test_podman_aio.TestAcmeRenewalCase",
        "test_podman_aio.TestAcmeRenewalProbe",
        "test_podman_aio.TestAcmeOutageCase",
        "test_podman_aio.TestAcmeOutageProbe",
        "test_podman_aio.TestChannelCases",
        "test_podman_aio.TestDomainChangeCase",
        "test_podman_aio.TestPacketEvidenceCase",
        "test_podman_aio.TestRedactedCredentialsCase",
        "test_podman_aio.TestDiagnosticArtifactsCase",
        "test_podman_aio.TestDiagnosticFailureCase",
        "test_podman_aio.TestRevocationTransferRetry",
        "test_podman_dns.TestDnsProbe",
        "test_podman_dns.TestDnsZoneStore",
        "test_podman_dns.TestDnsCase",
        "test_podman_dns.TestDnsCaseWiring",
        "test_podman_subscriptions.TestPanelSubscriptionProbe",
        "test_podman_subscriptions.TestChannelClientSurface",
        "test_podman_subscriptions.TestSubscriptionClientProbe",
        "test_podman_subscriptions.TestSubscriptionCases",
        "test_podman_subscriptions.TestSubscriptionEdgeCases",
        "test_podman_subscriptions.TestSubscriptionTopology",
        "test_podman_subscriptions.TestSubscriptionWiring",
        "test_podman_subscriptions.TestSubscriptionProbeCredentials",
        "test_podman_subscriptions.TestLiveSubscriptionProbeCredentials",
        "test_podman_traffic.TestTrafficProbeHelpers",
        "test_podman_traffic.TestTrafficEngine",
        "test_podman_traffic.TestTrafficProbeTransfer",
        "test_podman_traffic.TestTrafficProbeTransferOne",
        "test_podman_traffic.TestTrafficProbeDirect",
        "test_podman_traffic.TestTrafficProbeRevocation",
        "test_podman_traffic.TestTrafficProbeProhibited",
        "test_podman_traffic.TestTrafficProbeReadiness",
        "test_podman_traffic.TestMihomoLaunch",
        "test_podman_traffic.TestDataPlaneCase",
        "test_podman_traffic.TestMatrixCase",
        "test_podman_traffic.TestRevocationCase",
        "test_podman_traffic.TestTrafficTopology",
        "test_podman_ingress.TestListenerPort",
        "test_podman_ingress.TestProbePersistsNothing",
        "test_podman_ingress.TestMeasure",
        "test_podman_ingress.TestEvaluate",
        "test_podman_ingress.TestEvidenceAndRequire",
        "test_podman_ingress.TestEdgeLogWitness",
        "test_podman_image_cache.TestPinnedReferences",
        "test_podman_image_cache.TestSaveAndLoad",
        "test_podman_matrix.TestProtocolMatrix",
        "test_podman_matrix.TestMatrixCatalog",
        "test_podman_matrix.TestHostProjection",
        "test_podman_multi_node.TestMultiNodePlan",
        "test_podman_multi_node.TestSshHostKeyCase",
        "test_podman_multi_node.TestMultiNodeRoles",
        "test_podman_multi_node.TestNodeTrustPin",
        "test_podman_multi_node.TestPodmanExecAttachesStdin",
        "test_podman_multi_node.TestMultiNodeZone",
        "test_podman_multi_node.TestNodeProvisioningCommand",
        "test_podman_multi_node.TestNodeControlReport",
        "test_podman_multi_node.TestNodeSecurityReadback",
        "test_podman_multi_node.TestPanelAddressCase",
        "test_podman_multi_node.TestMtlsVerifierReport",
        "test_podman_multi_node.TestMtlsNegativeReport",
        "test_podman_multi_node.TestMtlsCases",
        "test_podman_multi_node.TestMtlsProbeMemoization",
        "test_podman_multi_node.TestNodeRegistrationCase",
        "test_podman_multi_node.TestRunnerEntrypoint",
        "test_podman_multi_node.TestMultiNodeCounts",
        "test_podman_multi_node.TestMatrixCase",
        "test_podman_multi_node.TestEgressCase",
        "test_podman_multi_node.TestDataPlaneSourceEvidence",
        "test_podman_multi_node.TestMultiNodeSuite",
        "test_podman_multi_node.TestNginxConfigCase",
        "test_podman_multi_node.TestTlsSurfaceCase",
        "test_podman_multi_node.TestCoverDeriveCase",
        "test_podman_multi_node.TestCoverSiteCase",
        "test_podman_multi_node.TestCoverRouteCase",
        "test_podman_multi_node.TestVisionRouteCase",
        "test_podman_multi_node.TestAcme80Case",
        "test_podman_multi_node.TestCoverUnresolvedCase",
        "test_podman_multi_node.TestNodeEdgeCase",
        "test_podman_multi_node.TestLogSafeBothNodes",
        "test_podman_multi_node.TestNodeMigrationCase",
        "test_podman_multi_node.TestNodeResumeAndComposedMixedCase",
        "test_podman_multi_node.TestNginxPinCase",
        "test_podman_multi_node.TestInsecurePeerSan",
        "test_podman_multi_node.TestBackupProbeScript",
        "test_podman_multi_node.TestBackupCase",
        "test_podman_multi_node.TestBackupArchiveParsing",
        "test_podman_multi_node.TestBackupVolumeProbe",
        "test_podman_multi_node.TestArtifactLeaks",
        "test_podman_multi_node.TestBackupVolumeCase",
        "test_podman_multi_node.TestBackupRejectCase",
        "test_podman_multi_node.TestRestoreScope",
        "test_podman_multi_node.TestRestoreCase",
        "test_podman_multi_node.TestNodeEnvProbe",
        "test_podman_multi_node.TestNodeOutageCase",
        "test_podman_multi_node.TestNodePeerWait",
        "test_podman_multi_node.TestNodeRestartCase",
        "test_podman_multi_node.TestSshServiceDownCase",
        "test_podman_multi_node.TestNodeUnitControl",
        "test_podman_multi_node.TestPanelAccessCase",
        "test_podman_multi_node.TestDuplicateAddCase",
        "test_podman_multi_node.TestIpv6PolicyCase",
        "test_podman_multi_node.TestPacketWrongHostCase",
        "test_podman_multi_node.TestVisionCompensationCase",
        "test_podman_multi_node.TestAddNodeRefusedCase",
        "test_podman_multi_node.TestPartialSuccessCase",
        "test_podman_multi_node.TestWizardFlowCase",
        "test_podman_multi_node.TestNodeNameCase",
        "test_podman_panel_only.TestUnreachableDecisionCase",
        "test_podman_multi_node.TestEnvContractCase",
        "test_podman_panel_only.TestPanelOnlySuite",
        "test_podman_panel_only.TestPanelOnlyInstallCase",
        "test_podman_panel_only.TestPanelOnlyHostCase",
        "test_podman_panel_only.TestPanelOnlyApiCase",
        "test_podman_panel_only.TestPanelOnlySquadCase",
        "test_podman_panel_only.TestPanelOnlyRefusalProbe",
        "test_podman_panel_only.TestPanelOnlyAddNodeRefusedCase",
        "test_podman_denial.TestDenialParsers",
        "test_podman_denial.TestDenialClassification",
        "test_podman_denial.TestManagementDenialCase",
        "test_podman_denial.TestDenialClassificationCase",
        "test_podman_denial.TestDenialFactsVantage",
        "test_podman_denial.TestHostFirewallParsers",
        "test_podman_denial.TestHostFirewallIpv6Parsers",
        "test_podman_cluster.TestClusterScope",
        "test_podman_cluster.TestClusterCases",
        "test_podman_cluster.TestVisionCase",
        "test_podman_node_state.TestNodeProbeParsing",
        "test_podman_node_state.TestNodeProbeContract",
        "test_podman_node_state.TestNodeStateCase",
        "test_podman_node_state.TestNodeConfigCase",
        "test_podman_node_state.TestNodeCoreVersion",
        "test_podman_node_subscriptions.TestSubscriptionDomains",
        "test_podman_node_subscriptions.TestClusterSubscriptionInventory",
        "test_podman_node_subscriptions.TestNodeSubscriptionCases",
        "test_podman_node_subscriptions.TestNodeNames",
        "test_podman_node_subscriptions.TestMatrixExpectations",
        "test_podman_node_subscriptions.TestNodeDataPlaneCase",
        "test_podman_cleanup.TestPodmanStaleRunRecovery",
        "test_podman_cleanup.TestBuiltImageCleanup",
        "test_podman_cleanup.TestEntrypointReclaimsStaleRuns",
        "test_podman_dot_policy.TestBlockedEncryptedPath",
        "test_podman_dot_policy.TestUnverifiableRestoration",
        "test_podman_docs.TestDiscoveryInventory",
        "test_podman_docs.TestDurablePagesResolveWhatTheyCite",
        "test_podman_docs.TestPanelApiContract",
        "test_podman_docs.TestSubscriptionFamilyInventory",
        "test_podman_docs.TestJsonShapeContract",
        "test_podman_docs.TestLiveContractReconciliation",
        "test_podman_docs.TestLiveContractParity",
        "test_podman_docs.TestOsMatrixReconciliation",
        "test_podman_docs.TestReusableFixtureInventory",
        "test_podman_docs.TestContourBoundary",
        "test_podman_docs.TestPodmanE2EDocumentation",
        "test_podman_docs.TestResultStatusContract",
        "test_podman_docs.TestTeardownPolicyContract",
        "test_podman_docs.TestVisionContract",
        "test_fixture_dns.TestDnsFixture",
        "test_fixture_echo.TestEchoFixture",
        "test_fixture_echo.TestEchoFixtureSourceAllowlist",
        "test_ci_isolation.TestNormalCiIsolation",
        "test_podman_images.TestPodmanImagePinning",
        "test_podman_images.TestPodmanEnvironmentFingerprint",
        "test_podman_preconditions.TestPodmanPrivilegeScopes",
        "test_podman_readiness.TestNoUnboundedWaits",
        "test_podman_readiness.TestWaitUntil",
        "test_podman_readiness.TestBoundedReadinessHelpers",
        "test_podman_runner.TestPodmanRunnerContract",
        "test_podman_runtime_distribution.TestRuntimeMount",
        "test_podman_runner.TestResultSemantics",
        "test_podman_runner.TestHarnessLimitVerdict",
        "test_podman_runner.TestPodmanRunOwnership",
        "test_podman_runner.TestArtifactOwnership",
        "test_podman_runner.TestFailureDiagnosticsHook",
        "test_podman_runner.TestPodmanDiagnosticsBundle",
        "test_podman_runner.TestPodmanContainerDiscovery",
        "test_podman_groups.TestGroupDefinitions",
        "test_podman_groups.TestUnmet",
        "test_podman_groups.TestRequiredGroupRun",
        "test_podman_gate.TestPodmanGateContract",
        "test_podman_pre_push.TestPrePushGate",
        "test_podman_pre_push.TestTheGateRefusesARealDirtyTree",
        "test_podman_gate_tiers.TestGateTiers",
        "test_podman_acme_mode.TestAcmeMode",
        "test_podman_tls_anchors.TestTlsAnchors",
        "test_podman_budget.TestDeclaredBudget",
        "test_podman_budget.TestBudgetCase",
        "test_podman_budget.TestEntrypointBudget",
        "test_podman_budget.TestOperationCeilings",
        "test_podman_status.TestStatusCase",
        "test_podman_live_status.TestLiveStatus",
        "test_live_vps_negative.TestNegativeProbesRefuseUnobservablePremises",
        "test_live_vps_status.TestPrerequisiteStatusIsIncomplete",
        "test_live_vps_status.TestAFailedSubscriptionFetchIsNamed",
        "test_live_vps_status.TestSubscriptionFetchRaisesRatherThanEmptying",
        "test_live_vps_status.TestPrerequisiteExitStatus",
        "test_live_vps_pathprobe.TestTheVerdictTable",
        "test_live_vps_pathprobe.TestTheProbeDrivesBothCaptures",
        "test_live_vps_pathprobe.TestTheVerdictIsKeyedByHostAndPort",
        "test_live_vps_pathprobe.TestTwoTargetsAreMeasuredIndependently",
        "test_live_vps_pathprobe.TestTwoMeasurementsAreComparedByVerdict",
        "test_live_vps_advisories.TestTheStartupBanner",
        "test_live_vps_advisories.TestTheSummaryLeadsWithTheAdvisory",
        "test_live_vps_advisories.TestTheJUnitMessageKeepsTheReason",
        "test_live_vps_hysteria2.TestTheTransportIsReadOnce",
        "test_live_vps_hysteria2.TestThePathVerdictIsMandatory",
        "test_live_vps_hysteria2.TestClassificationByPathAndEvidence",
        "test_live_vps_hysteria2.TestTheBlockedCaseIsNotStarted",
        "test_live_vps_hysteria2.TestOffloadReachesTheAggregate",
        "test_live_vps_hysteria2.TestEvidenceIsKeptPerSide",
        "test_live_vps_hysteria2.TestAMissingSideIsNotAZero",
        "test_live_vps_hysteria2.TestTheCaseCaptureDecidesBeforeEgress",
        "test_live_vps_hysteria2.TestTheRequestRunsWithoutAttribution",
        "test_live_vps_hysteria2.TestAFailedTcpRequestKeepsItsError",
        "test_live_vps_hysteria2.TestAttributionIsPerSide",
        "test_live_vps_hysteria2.TestOnlyTheTargetDecidesRelayed",
        "test_live_vps_hysteria2.TestTcpWithoutAttributionIsNotAVerdict",
        "test_live_vps_hysteria2.TestACaptureThatNeverStartedKeepsThePath",
        "test_live_vps_hysteria2.TestTcpNeedsBothAddresses",
        "test_live_vps_hysteria2.TestAMissingAddressIsNotAMissingSummary",
        "test_live_vps_path_wiring.TestPreflightMeasuresAndPrints",
        "test_live_vps_path_wiring.TestTrafficMeasuresByInventoryPort",
        "test_live_vps_path_wiring.TestTheTrafficPhaseIsRemeasurable",
        "test_live_vps_path_wiring.TestTheOperatorDoesNotPrintTheBanner",
        "test_podman_harness_timeouts.TestHarnessTimeouts",
        "test_podman_harness_timeouts.TestTheLintIsNotFooled",
        "test_podman_run_options.TestSummaryArtifact",
        "test_podman_run_options.TestOnlySelection",
        "test_podman_run_options.TestOnlyFromTheCommandLine",
        "test_podman_run_options.TestKeepFromTheCommandLine",
        "test_podman_run_options.TestReuseFromTheCommandLine",
        "test_podman_run_options.TestReuseResolution",
        "test_podman_run_options.TestPanelVersionOption",
        "test_podman_teardown.TestTeardownCase",
        "test_podman_preflight_cases.TestPreflightRegistration",
        "test_podman_preflight_cases.TestPreflightLocalCases",
        "test_podman_preflight_cases.TestPreflightDnsCases",
        "test_podman_negative_matrix.TestNegativeMatrixRegistration",
        "test_podman_negative_matrix.TestNegativeMatrixCases",
        "test_podman_negative_matrix.TestNegativeMatrixDamage",
        "test_podman_negative_matrix.TestNegativeCaseIds",
        "test_podman_lock_cases.TestLockHolderProgram",
        "test_podman_lock_cases.TestPairLockOverLocalHolders",
        "test_podman_lock_cases.TestLeaseContract",
        "test_podman_lock_cases.TestRunStateGate",
        "test_podman_lock_cases.TestLockDrivers",
        "test_podman_lock_cases.TestCaseGuards",
        "test_podman_lock_cases.TestOwnershipShapeCapability",
        "test_podman_lock_cases.TestNodeLeasePlumbing",
        "test_podman_lock_cases.TestCliEntryPointTable",
        "test_podman_lock_cases.TestCliCommandConstruction",
        "test_podman_lock_cases.TestLockRegistration",
        "test_podman_runstate_cases.TestRunStateCases",
        "test_podman_runstate_cases.TestRunStateRegistration",
        "test_podman_environment_gate.TestEnvironmentGateRegistration",
        "test_podman_environment_gate.TestGateHostBootstrap",
        "test_podman_environment_gate.TestEnvironmentGateCases",
        "test_podman_environment_gate.TestEnvironmentGateDamage",
        "test_podman_trust_bundle.TestTrustBundleRegistration",
        "test_podman_trust_bundle.TestProductionBundleCase",
        "test_podman_trust_bundle.TestTrustBundleDamage",
        "test_podman_staging_trust.TestStagingTrustRegistration",
        "test_podman_staging_trust.TestStagingTrustCases",
        "test_podman_staging_trust.TestStagingTrustDamage",
        "test_podman_skip_policy.TestSkipPolicyRegistration",
        "test_podman_skip_policy.TestSkippedTrafficCase",
        "test_podman_skip_policy.TestSkipPolicyDamage",
        "test_podman_local_ci.TestLocalCiRegistration",
        "test_podman_local_ci.TestLocalCiCase",
        "test_podman_local_ci.TestLocalCiDamage",
        "test_podman_operator_access.TestOperatorAccessRegistration",
        "test_podman_operator_access.TestOperatorAccessCases",
        "test_podman_operator_access.TestOperatorAccessDamage",
        "test_podman_hook_ownership.TestHookOwnershipRegistration",
        "test_podman_hook_ownership.TestHookOwnershipCase",
        "test_podman_hook_ownership.TestHookOwnershipDamage",
        "test_podman_hook_ownership.TestHookShapeCase",
        "test_podman_hook_ownership.TestHookShapeDamage",
        "test_podman_ownership.TestOwnershipRegistration",
        "test_podman_ownership.TestOwnershipCase",
        "test_podman_ownership.TestOwnershipDamage",
        "test_podman_ownership_targets.TestOwnershipTargetsRegistration",
        "test_podman_ownership_targets.TestOwnershipTargetsCase",
        "test_podman_ownership_targets.TestOwnershipTargetsDamage",
        "test_podman_firewall_image.TestFirewallImageRegistration",
        "test_podman_firewall_image.TestFirewallImageCase",
        "test_podman_firewall_image.TestFirewallImageDamage",
        "test_podman_firewall_image.TestFirewallImageTraceability",
        "test_podman_mutation_baseline.TestMutationBaselineRegistration",
        "test_podman_mutation_baseline.TestMutationBaselineCase",
        "test_podman_mutation_baseline.TestMutationBaselineDamage",
        "test_podman_node_journal.TestNodeJournalRegistration",
        "test_podman_node_journal.TestNodeJournalCase",
        "test_podman_node_journal.TestNodeJournalDamage",
        "test_podman_package_residual.TestPackageResidualRegistration",
        "test_podman_package_residual.TestPackageResidualCase",
        "test_podman_package_residual.TestPackageResidualDamage",
        "test_podman_signal_compensation.TestSignalCompensationRegistration",
        "test_podman_signal_compensation.TestSignalCompensationCase",
        "test_podman_signal_compensation.TestSignalCompensationDamage",
        "test_podman_transaction_recovery.TestTransactionRecoveryRegistration",
        "test_podman_transaction_recovery.TestTransactionRecoveryCase",
        "test_podman_transaction_recovery.TestTransactionRecoveryDamage",
        "test_podman_rollback_sides.TestRollbackSidesRegistration",
        "test_podman_rollback_sides.TestRollbackSidesCase",
        "test_podman_rollback_sides.TestRollbackSideRecord",
        "test_podman_rollback_sides.TestRollbackSidesDamage",
        "test_podman_negative_journal.TestNegativeJournalRegistration",
        "test_podman_negative_journal.TestNegativeJournalScript",
        "test_podman_negative_journal.TestNegativeJournalCase",
        "test_podman_negative_journal.TestNegativeJournalDamage",
        "test_podman_revocation.TestRevocationRegistration",
        "test_podman_revocation.TestRevocationCase",
        "test_podman_revocation.TestRevocationDamage",
        "test_podman_vision.TestVisionConfigCase",
        "test_podman_vision.TestVisionGateCase",
        "test_podman_vision.TestEndpointContract",
        "test_podman_catalog.TestImplementationRegistry",
        "test_podman_catalog.TestDivergenceGuard",
        "test_podman_catalog.TestEntrypointRefusesAnUnknownSuite",
        "test_podman_catalog.TestJustifiedExclusions",
        "test_podman_catalog.TestParityInventory",
        "test_podman_catalog.TestPodmanFirstPromotion",
        "test_podman_catalog.TestPromotionPath",
        "test_podman_catalog.TestRunStarts",
        "test_podman_catalog.TestScenarioClassification",
        "test_podman_behaviors.TestBehaviorInventory",
        "test_podman_contracts.TestSharedContracts",
        "test_ci_workflows.TestIndependentAcceptanceWorkflows",
        "test_podman_redaction.TestRedactionFilter",
        "test_podman_redaction.TestArtifactTreeHoldsNoSentinel",
        "test_podman_redaction.TestDiagnosticsNeverPrintValues",
        "test_podman_redaction.TestProbeStdoutHoldsNoSentinel",
        "test_podman_traceability.TestTraceabilityRules",
        "test_podman_traceability.TestNamedBehaviours",
        "test_podman_cascade.TestPodmanCascade",
        "test_run_ci_parallel.TestRunCiParallel",
    ),
    "integration": (
        "test_api_client.TestAPIClient",
        "test_api_client.TestAttachSquadToUser",
        "test_api_client.TestHostLabels",
        "test_api_client.TestNodeCountryIsARecordedField",
        "test_api_client.TestHostReconciliation",
        "test_api_client.TestDomainChangeRecords",
        "test_api_client.TestRepeatedInstallContract",
        "test_api_client.TestServerRoutingCatalog",
        "test_api_client.TestServerRoutingCompiler",
        "test_api_client.TestServerRoutingState",
        "test_geodata_refresh.TestGeodataRefresh",
        "test_server_routing_lifecycle.TestServerRoutingLifecycle",
        "test_server_routing_cli.TestServerRoutingCLI",
        "test_server_routing_recovery.TestServerRoutingRecovery",
        "test_server_routing_wizard.TestServerRoutingWizard",
        "test_server_routing_backup.TestServerRoutingBackup",
        "test_podman_server_routing.TestPodmanServerRouting",
        "test_integration.TestIntegration",
    ),
    "services": (
        "test_services.TestServices",
    ),
    "root": (
        "test_root.TestRoot",
        "test_root.TestSwapAvoidsFallocateOnXfs",
        "test_spec_statements.TestCorrectedSpecStatements",
        "test_subscription_presets.TestFetchAndRecord",
        "test_subscription_presets.TestFamilyContracts",
        "test_subscription_presets.TestVariantMatrix",
        "test_subscription_presets.TestRuntimeKeysAreNotThePreset",
        "test_subscription_presets.TestTransportRetries",
        "test_subscription_presets.TestThePositionalInstallHasNoPresetStep",
        "test_subscription_template_apply.TestTemplatePatchShape",
        "test_subscription_template_apply.TestApplyIsAllOrNothing",
        "test_subscription_template_apply.TestDefaultRowSelection",
        "test_subscription_template_apply.TestStateRecords",
        "test_subscription_template_apply.TestJournalAcceptsATemplate",
        "test_gitignore_rules.TestIgnoreRulesAreNarrow",
        "test_cleanup_guard_root.TestCleanupRemovesAnOwnedOverride",
        "test_root.TestFail2banJailOnAHost",
        "test_root.TestDotPolicyOnAHost",
        "test_root.TestChannelSwitchRollback",
    ),
    "systemd": (
        "test_systemd_runner.TestSystemdRunner",
        "test_systemd_boot.TestBootReportsAKilledGuest",
        "test_systemd_boot.TestBootMatrixUsesOneRootfsPerDistribution",
        "test_systemd_boot.TestBootSourceReportsTheKilledGuest",
    ),
}


WORKER_CLASS_TIMEOUT_SECONDS = 1800


def parse_shard(spec):
    """Parse a deterministic ``K/N`` shard specification (1 <= K <= N)."""
    if not isinstance(spec, str) or spec.count("/") != 1:
        raise ValueError(f"Invalid shard {spec!r}: expected K/N with 1 <= K <= N")
    raw_index, raw_count = spec.split("/", 1)
    if not (raw_index.isascii() and raw_index.isdigit() and raw_count.isascii() and raw_count.isdigit()):
        raise ValueError(f"Invalid shard {spec!r}: expected positive integers K/N")
    shard_index = int(raw_index)
    shard_count = int(raw_count)
    if shard_count < 1 or shard_index < 1 or shard_index > shard_count:
        raise ValueError(
            f"Invalid shard {spec!r}: shard index must satisfy 1 <= K <= N (got {shard_index}/{shard_count})"
        )
    return shard_index, shard_count


def partition_classes(class_counts, shard_index, shard_count):
    """Deterministically partition ``(class_name, test_count)`` pairs into ``shard_count`` balanced shards.

    Uses greedy longest-processing-time assignment over ``(-weight, class_name)``
    so every shard receives a balanced disjoint subset and the union across
    ``1..shard_count`` equals the exact input class set.
    """
    if type(shard_count) is not int or type(shard_index) is not int:
        raise ValueError("shard_index and shard_count must be integers")
    if shard_count < 1 or shard_index < 1 or shard_index > shard_count:
        raise ValueError(
            f"Invalid shard {shard_index}/{shard_count}: must satisfy 1 <= K <= N"
        )
    seen = set()
    normalized = []
    for class_name, weight in class_counts:
        name = str(class_name)
        if name in seen:
            raise ValueError(f"Duplicate class in partition input: {name}")
        seen.add(name)
        normalized.append((name, max(int(weight), 1)))

    ordered = sorted(normalized, key=lambda item: (-item[1], item[0]))
    buckets = [[] for _ in range(shard_count)]
    loads = [0] * shard_count
    for name, weight in ordered:
        target = min(range(shard_count), key=lambda idx: (loads[idx], idx))
        buckets[target].append(name)
        loads[target] += weight
    return sorted(buckets[shard_index - 1])


def _check_privilege(suite_name):
    if (suite_name in ("root", "systemd")) != (os.geteuid() == 0):
        required_euid = "EUID 0" if suite_name in ("root", "systemd") else "EUID != 0"
        print(f"PRIVILEGE: FAIL — {suite_name} requires {required_euid}", file=sys.stderr)
        return False
    return True


def collect_classes(announce=True):
    directory = Path(__file__).resolve().parent
    for entry in (str(directory.parent), str(directory)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    modules = sorted(directory.glob("test_*.py"))
    classes = {}

    for path in modules:
        module = importlib.import_module(path.stem)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, unittest.TestCase) and cls.__module__ == module.__name__:
                classes[f"{module.__name__}.{cls.__qualname__}"] = cls

    assignments = {}
    for suite, names in SUITES.items():
        for name in names:
            if name in assignments:
                raise ValueError(f"Duplicate suite assignment: {name}")
            assignments[name] = suite

    unassigned = sorted(classes.keys() - assignments.keys())
    stale = sorted(assignments.keys() - classes.keys())
    if unassigned or stale:
        raise ValueError(f"Unassigned TestCase classes: {unassigned}; stale registry entries: {stale}")

    loader = unittest.TestLoader()
    suites_by_class = {name: [] for name in SUITES}
    test_ids = set()

    for name, cls in sorted(classes.items()):
        if not loader.getTestCaseNames(cls):
            raise ValueError(f"TestCase has no test methods: {name}")
        tests = list(loader.loadTestsFromTestCase(cls))
        for test in tests:
            if test.id() in test_ids:
                raise ValueError(f"Duplicate test ID: {test.id()}")
            test_ids.add(test.id())
        suites_by_class[assignments[name]].append((name, tests))

    if loader.errors:
        raise ValueError("Test collection errors: " + "\n".join(loader.errors))

    for name, class_entries in suites_by_class.items():
        if not class_entries:
            raise ValueError(f"Empty suite: {name}")

    if announce:
        print("CI TEST INVENTORY")
        print(f"Modules:          {len(modules)}")
        print(f"TestCase classes: {len(classes)}")
        print(f"Unique tests:     {len(test_ids)}")
        for name, class_entries in suites_by_class.items():
            total = sum(len(tests) for _, tests in class_entries)
            print(f"{name:15}: {total}")
        print("COMPLETENESS: PASS", flush=True)
    return suites_by_class


def collect():
    suites_by_class = collect_classes(announce=True)
    return {
        name: [test for _, tests in class_entries for test in tests]
        for name, class_entries in suites_by_class.items()
    }


def _resolve_test_class(class_name, tests_dir):
    repo_root = Path(__file__).resolve().parent.parent
    for entry in (str(repo_root), str(tests_dir)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    module_name, _, qualname = class_name.partition(".")
    if not module_name or not qualname:
        raise ValueError(f"Invalid test class identifier: {class_name!r}")
    obj = importlib.import_module(module_name)
    for part in qualname.split("."):
        obj = getattr(obj, part)
    if not (inspect.isclass(obj) and issubclass(obj, unittest.TestCase)):
        raise TypeError(f"{class_name!r} is not a unittest.TestCase subclass")
    return obj


REQUIRED_NONROOT_TESTS = frozenset({
    "test_cascade.TestCascadeCoreXrayValidation.test_compiled_profile_passes_xray_run_test_and_user_empty_rule_behavior",
    "test_cascade.TestCascadeCoreXrayValidation.test_retired_only_profile_passes_xray_run_test_with_csv_block_and_uuidv4_range",
})


class _CiTestResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.required_successes = set()

    def addSuccess(self, test):
        super().addSuccess(test)
        if test.id() in REQUIRED_NONROOT_TESTS:
            self.required_successes.add(test.id())


def _required_tests_passed(successes, required):
    missing = required.difference(successes)
    for test_id in sorted(missing):
        print(f"REQUIRED TEST: FAIL — no successful result for {test_id}", file=sys.stderr)
    return not missing


def _run_worker_class(class_name, result_path, tests_dir=None):
    target_dir = Path(tests_dir) if tests_dir else Path(__file__).resolve().parent
    started = time.monotonic()
    cls = _resolve_test_class(class_name, target_dir)
    suite = unittest.TestLoader().loadTestsFromTestCase(cls)
    with open(os.devnull, "w", encoding="utf-8") as sink:
        result = unittest.TextTestRunner(stream=sink, verbosity=0, resultclass=_CiTestResult).run(suite)
    payload = {
        "class_name": class_name,
        "required_successes": sorted(result.required_successes),
        "tests_run": result.testsRun,
        "failures": [(test.id(), tb) for test, tb in result.failures],
        "errors": [(test.id(), tb) for test, tb in result.errors],
        "skipped": [(test.id(), reason) for test, reason in result.skipped],
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": [test.id() for test in result.unexpectedSuccesses],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "was_successful": result.wasSuccessful(),
    }
    Path(result_path).write_text(json.dumps(payload), encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


def _execute_class_subprocess(class_name, suite_name, result_dir, tests_dir=None):
    safe_name = class_name.replace("/", "_").replace(".", "__")
    result_path = Path(result_dir) / f"{safe_name}.json"
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker-class",
        class_name,
        "--worker-suite",
        suite_name,
        "--worker-result",
        str(result_path),
    ]
    if tests_dir is not None:
        cmd.extend(["--worker-dir", str(tests_dir)])
    started = time.monotonic()
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=WORKER_CLASS_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stderr_text = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        return {
            "class_name": class_name,
            "tests_run": 0,
            "failures": [],
            "errors": [(class_name, f"Worker timed out after {WORKER_CLASS_TIMEOUT_SECONDS}s\n{stderr_text}")],
            "skipped": [],
            "expected_failures": 0,
            "unexpected_successes": [],
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "was_successful": False,
        }

    if result_path.is_file():
        try:
            payload = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            payload = None
            parse_error = str(exc)
        else:
            parse_error = ""
        if isinstance(payload, dict):
            if completed.returncode != 0 and payload.get("was_successful"):
                payload["was_successful"] = False
                payload.setdefault("errors", []).append(
                    (class_name, f"Worker exited with status {completed.returncode}\n{completed.stderr}")
                )
            return payload
    else:
        parse_error = "worker produced no result file"

    detail = (
        f"Worker failed unexpectedly for {class_name} (exit {completed.returncode}: {parse_error})\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    ).strip()
    return {
        "class_name": class_name,
        "tests_run": 0,
        "failures": [],
        "errors": [(class_name, detail)],
        "skipped": [],
        "expected_failures": 0,
        "unexpected_successes": [],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "was_successful": False,
    }


def run_parallel_classes(class_entries, suite_name, workers, tests_dir=None, *, required=frozenset()):
    """Execute ``(class_name, weight)`` entries across ``workers`` isolated subprocesses."""
    started = time.monotonic()
    ordered = sorted(class_entries, key=lambda item: (-item[1], item[0]))
    results = []
    with tempfile.TemporaryDirectory(prefix="gowave-ci-workers-") as tmp_dir:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_execute_class_subprocess, class_name, suite_name, tmp_dir, tests_dir): class_name
                for class_name, _ in ordered
            }
            for future in as_completed(futures):
                class_name = futures[future]
                payload = future.result()
                results.append(payload)
                status = "ok" if payload["was_successful"] else "FAIL"
                print(
                    f"[{status}] {class_name} ({payload['tests_run']} tests in {payload['elapsed_seconds']:.2f}s)",
                    flush=True,
                )

    results.sort(key=lambda item: item["class_name"])
    total_tests = sum(item["tests_run"] for item in results)
    total_failures = sum(len(item["failures"]) for item in results)
    total_errors = sum(len(item["errors"]) for item in results)
    total_skipped = sum(len(item["skipped"]) for item in results)
    total_unexpected = sum(len(item["unexpected_successes"]) for item in results)
    failed_classes = [item for item in results if not item["was_successful"]]

    if failed_classes:
        print("\n" + "=" * 70, file=sys.stderr)
        print("PARALLEL WORKER FAILURES", file=sys.stderr)
        print("=" * 70, file=sys.stderr)
        for item in failed_classes:
            print(f"\nClass: {item['class_name']}", file=sys.stderr)
            for test_id, tb in item["failures"]:
                print(f"FAIL: {test_id}\n{tb}", file=sys.stderr)
            for test_id, tb in item["errors"]:
                print(f"ERROR: {test_id}\n{tb}", file=sys.stderr)
            for test_id in item["unexpected_successes"]:
                print(f"UNEXPECTED SUCCESS: {test_id}", file=sys.stderr)

    elapsed = time.monotonic() - started
    summary_parts = [f"Ran {total_tests} tests across {len(results)} classes in {elapsed:.3f}s (workers={workers})"]
    details = []
    if total_failures:
        details.append(f"failures={total_failures}")
    if total_errors:
        details.append(f"errors={total_errors}")
    if total_unexpected:
        details.append(f"unexpected successes={total_unexpected}")
    if total_skipped:
        details.append(f"skipped={total_skipped}")
    required_ok = _required_tests_passed(
        (test_id for item in results if item["was_successful"] for test_id in item.get("required_successes", ())),
        required,
    )
    passed = not failed_classes and required_ok
    verdict = "OK" if passed else "FAILED"
    suffix = f" ({', '.join(details)})" if details else ""
    print(f"\n{summary_parts[0]}\n{verdict}{suffix}", flush=True)
    return 0 if passed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-completeness", action="store_true", help="Validate test class registry completeness")
    mode.add_argument("--suite", choices=SUITES.keys(), help="Target test suite to execute")
    mode.add_argument("--worker-class", help=argparse.SUPPRESS)
    parser.add_argument("--workers", type=int, default=1, help="Number of parallel worker processes (default: 1)")
    parser.add_argument("--shard", metavar="K/N", help="Execute deterministic shard K of N (1 <= K <= N)")
    parser.add_argument("--worker-suite", choices=SUITES.keys(), help=argparse.SUPPRESS)
    parser.add_argument("--worker-result", help=argparse.SUPPRESS)
    parser.add_argument("--worker-dir", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.workers < 1:
        print(f"ARGUMENTS: FAIL — --workers must be >= 1 (got {args.workers})", file=sys.stderr)
        return 2

    shard = None
    if args.shard is not None:
        try:
            shard = parse_shard(args.shard)
        except ValueError as error:
            print(f"ARGUMENTS: FAIL — {error}", file=sys.stderr)
            return 2

    if args.worker_class:
        if not args.worker_result or not args.worker_suite:
            print("ARGUMENTS: FAIL — --worker-class requires --worker-suite and --worker-result", file=sys.stderr)
            return 2
        if not _check_privilege(args.worker_suite):
            return 1
        return _run_worker_class(args.worker_class, args.worker_result, tests_dir=args.worker_dir)

    # Enforce EUID privilege separation:
    # nonroot, integration, services require os.geteuid() != 0
    # root, systemd require os.geteuid() == 0
    if args.suite and not _check_privilege(args.suite):
        return 1

    try:
        suites_by_class = collect_classes(announce=True)
    except (Exception, SystemExit) as error:
        print(f"COMPLETENESS: FAIL — {error}", file=sys.stderr)
        return 1

    if args.check_completeness:
        return 0

    required = frozenset()
    if args.suite == "nonroot" and os.environ.get("GITHUB_ACTIONS") == "true":
        xray_bin = Path(os.environ.get("GOWAVE_TEST_XRAY_BIN", ""))
        if not xray_bin.is_absolute() or not xray_bin.is_file() or not os.access(xray_bin, os.X_OK):
            print("REQUIRED TEST: FAIL — GOWAVE_TEST_XRAY_BIN must name an absolute executable file", file=sys.stderr)
            return 1
        required = REQUIRED_NONROOT_TESTS

    class_entries = suites_by_class[args.suite]
    if shard is not None:
        shard_index, shard_count = shard
        selected = set(
            partition_classes([(name, len(tests)) for name, tests in class_entries], shard_index, shard_count)
        )
        class_entries = [(name, tests) for name, tests in class_entries if name in selected]
        shard_test_count = sum(len(tests) for _, tests in class_entries)
        print(
            f"Shard {shard_index}/{shard_count}: {len(class_entries)} classes ({shard_test_count} tests)",
            flush=True,
        )
        if not class_entries:
            return 0 if _required_tests_passed((), required) else 1

    if args.workers == 1:
        suite_to_run = unittest.TestSuite([test for _, tests in class_entries for test in tests])
        result = unittest.TextTestRunner(verbosity=2, resultclass=_CiTestResult).run(suite_to_run)
        required_ok = _required_tests_passed(result.required_successes, required)
        return 0 if result.wasSuccessful() and required_ok else 1

    return run_parallel_classes(
        [(name, len(tests)) for name, tests in class_entries],
        suite_name=args.suite,
        workers=args.workers,
        required=required,
    )


if __name__ == "__main__":
    sys.exit(main())
