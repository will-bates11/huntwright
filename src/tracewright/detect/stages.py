"""One list of attack stages for AWS, Okta, Google Workspace and Google Cloud events, and one key per person.

The Microsoft markers in native.py match free-text display names. The sources here name
each operation exactly, so stages are an exact list of operation names. Only operations
that succeeded count, except recon, because a denied listing is still an attempt to map
the estate.

Stages: recon, credential, priv_esc, persistence, defense_evasion, execution, collection.
"""

from __future__ import annotations

PLATFORM_SOURCES = "('aws', 'okta', 'google_workspace', 'gcp')"


def _names(values: tuple[str, ...]) -> str:
    for value in values:
        if "'" in value:
            raise ValueError(f"operation name {value!r} must not contain a quote")
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


# AWS operations. Enumeration of identity, organization and secret inventory is recon;
# ordinary Describe calls on compute are not, because every engineer and pipeline makes them.
AWS_RECON_SERVICES = ("iam", "organizations", "sso", "identitystore", "access-analyzer")
AWS_RECON = (
    "GetCallerIdentity",
    "GetAccountAuthorizationDetails",
    "ListSecrets",
    "DescribeParameters",
    "ListFoundationModels",
    "GetFoundationModelAvailability",
)
AWS_CREDENTIAL = (
    "GetSecretValue",
    "BatchGetSecretValue",
    "GetParameter",
    "GetParameters",
    "GetParametersByPath",
    "GetPasswordData",
    "GetFederationToken",
)
AWS_PRIV_ESC = (
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
    "UpdateAssumeRolePolicy",
    "PutUserPermissionsBoundary",
    "DeleteUserPermissionsBoundary",
    "DeleteRolePermissionsBoundary",
)
# Inline policy writes are routine for pipelines; they count only when the policy grants
# every action on every resource (extra.grantsAllActions, set at ingest).
AWS_INLINE_POLICY = ("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicy")
AWS_PERSISTENCE = (
    "CreateUser",
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateServiceSpecificCredential",
    "UploadSSHPublicKey",
    "CreateSAMLProvider",
    "CreateOpenIDConnectProvider",
    "UpdateSAMLProvider",
    "EnableMFADevice",
)
AWS_DEFENSE_EVASION = (
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "DeleteDetector",
    "UpdateDetector",
    "DisassociateFromMasterAccount",
    "DisassociateFromAdministratorAccount",
    "DeleteFlowLogs",
    "DisableKey",
    "ScheduleKeyDeletion",
    "StopConfigurationRecorder",
    "DeleteConfigurationRecorder",
    "DeactivateMFADevice",
    "DeleteVirtualMFADevice",
    "DeleteLogGroup",
    "PutBucketLogging",
)
AWS_EXECUTION = ("SendCommand", "StartSession", "InvokeFunction", "RunInstances")
AWS_COLLECTION = ("GetObject", "CopyObject", "Scan", "ExportTableToPointInTime", "CreateSnapshot", "CopySnapshot")

OKTA_RECON = ("user.session.access_admin_app",)
OKTA_PRIV_ESC = (
    "user.account.privilege.grant",
    "group.privilege.grant",
    "iam.resourceset.bindings.add",
    "iam.role.create",
)
OKTA_PERSISTENCE = (
    "system.api_token.create",
    "application.lifecycle.create",
    "application.lifecycle.activate",
    "app.oauth2.as.consent.grant",
    "system.idp.lifecycle.create",
    "system.idp.lifecycle.activate",
    "user.mfa.factor.reset_all",
    "user.mfa.factor.activate",
    "user.account.reset_password",
)
OKTA_DEFENSE_EVASION = (
    "policy.lifecycle.deactivate",
    "policy.lifecycle.delete",
    "policy.rule.deactivate",
    "policy.rule.delete",
    "zone.deactivate",
    "zone.delete",
    "system.log_stream.lifecycle.deactivate",
    "system.log_stream.lifecycle.delete",
    "user.mfa.factor.deactivate",
)

GWS_PRIV_ESC = (
    "ASSIGN_ROLE",
    "GRANT_ADMIN_PRIVILEGE",
    "CREATE_ROLE",
    "ADD_PRIVILEGE",
    "GRANT_DELEGATED_ADMIN_PRIVILEGES",
)
GWS_PERSISTENCE = (
    "AUTHORIZE_API_CLIENT_ACCESS",
    "CREATE_USER",
    "ADD_TO_TRUSTED_OAUTH2_APPS",
    "CREATE_APPLICATION_SETTING",
    "ADD_RECOVERY_EMAIL",
    "CHANGE_RECOVERY_EMAIL",
)
GWS_DEFENSE_EVASION = (
    "ENFORCE_STRONG_AUTHENTICATION",
    "CHANGE_ALLOWED_TWO_STEP_VERIFICATION",
    "CHANGE_TWO_STEP_VERIFICATION_ENROLLMENT_PERIOD_DURATION",
    "TOGGLE_ALLOW_ADMIN_PASSWORD_RESET",
    "REMOVE_FROM_BLOCKED_OAUTH2_APPS",
)
GWS_COLLECTION = ("download", "TAKEOUT_DATA_EXPORT", "EMAIL_LOG_SEARCH")

# Google Cloud methods are matched on the last part of methodName, so the API version
# (v1, v2beta) does not matter. Compute and storage methods are lower-case and dotted.
GCP_RECON_SERVICES = (
    "iam.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudasset.googleapis.com",
    "serviceusage.googleapis.com",
)
GCP_RECON = ("GetIamPolicy", "TestIamPermissions", "SearchAllIamPolicies", "SearchAllResources", "ListSecrets")
GCP_CREDENTIAL = ("AccessSecretVersion", "GenerateAccessToken", "GenerateIdToken", "SignBlob", "SignJwt")
GCP_PERSISTENCE = (
    "CreateServiceAccountKey",
    "UploadServiceAccountKey",
    "CreateServiceAccount",
    "CreateWorkloadIdentityPoolProvider",
    "setMetadata",
    "setCommonInstanceMetadata",
)
GCP_LOGGING_EVASION = (
    "DeleteSink",
    "UpdateSink",
    "CreateExclusion",
    "UpdateExclusion",
    "DeleteLog",
    "DeleteBucket",
    "UpdateBucket",
)

SENSITIVE_STAGES = "('credential', 'priv_esc', 'persistence', 'defense_evasion')"

_OK = "event_outcome = 'success'"
_ACTION = "coalesce(event_action, '')"
_GCP_METHOD = "regexp_extract(coalesce(event_action, ''), '[^.]+$')"
_GCP_SERVICE = "coalesce(cloud_service, '')"
_SERVICE = "lower(split_part(coalesce(cloud_service, ''), '.', 1))"

# CASE branches for the three sources. native.py puts them ahead of the Microsoft markers,
# which match words such as "secret" or "password" anywhere in an action name.
PLATFORM_STAGE_BRANCHES = f"""
  WHEN log_product = 'aws' AND {_OK} AND {_ACTION} IN {_names(AWS_DEFENSE_EVASION)} THEN 'defense_evasion'
  WHEN log_product = 'aws' AND {_OK} AND ({_ACTION} IN {_names(AWS_PRIV_ESC)}
       OR ({_ACTION} IN {_names(AWS_INLINE_POLICY)}
           AND coalesce(json_extract_string(extra, '$.grantsAllActions'), '') = 'true')) THEN 'priv_esc'
  WHEN log_product = 'aws' AND {_OK} AND {_ACTION} IN {_names(AWS_PERSISTENCE)} THEN 'persistence'
  WHEN log_product = 'aws' AND {_OK} AND {_ACTION} IN {_names(AWS_CREDENTIAL)} THEN 'credential'
  WHEN log_product = 'aws' AND {_OK} AND {_ACTION} IN {_names(AWS_EXECUTION)} THEN 'execution'
  WHEN log_product = 'aws' AND {_OK} AND {_ACTION} IN {_names(AWS_COLLECTION)} THEN 'collection'
  WHEN log_product = 'aws' AND ({_ACTION} IN {_names(AWS_RECON)}
       OR ({_SERVICE} IN {_names(AWS_RECON_SERVICES)}
           AND regexp_matches({_ACTION}, '^(List|Get|Describe|Search)'))) THEN 'recon'
  WHEN log_product = 'okta' AND {_OK} AND {_ACTION} IN {_names(OKTA_DEFENSE_EVASION)} THEN 'defense_evasion'
  WHEN log_product = 'okta' AND {_OK} AND {_ACTION} IN {_names(OKTA_PRIV_ESC)} THEN 'priv_esc'
  WHEN log_product = 'okta' AND {_OK} AND {_ACTION} IN {_names(OKTA_PERSISTENCE)} THEN 'persistence'
  WHEN log_product = 'okta' AND {_ACTION} IN {_names(OKTA_RECON)} THEN 'recon'
  WHEN log_product = 'google_workspace' AND {_OK} AND {_ACTION} IN {_names(GWS_DEFENSE_EVASION)} THEN 'defense_evasion'
  WHEN log_product = 'google_workspace' AND {_OK} AND {_ACTION} IN {_names(GWS_PRIV_ESC)} THEN 'priv_esc'
  WHEN log_product = 'google_workspace' AND {_OK} AND {_ACTION} IN {_names(GWS_PERSISTENCE)} THEN 'persistence'
  WHEN log_product = 'google_workspace' AND {_OK} AND {_ACTION} IN {_names(GWS_COLLECTION)} THEN 'collection'
  WHEN log_product = 'gcp' AND {_OK} AND {_GCP_SERVICE} = 'logging.googleapis.com'
       AND {_GCP_METHOD} IN {_names(GCP_LOGGING_EVASION)} THEN 'defense_evasion'
  WHEN log_product = 'gcp' AND {_OK} AND {_GCP_METHOD} = 'DisableService'
       AND lower(coalesce(target_resource, ''))
           SIMILAR TO '.*/services/(logging|monitoring|securitycenter)[.]googleapis[.]com' THEN 'defense_evasion'
  WHEN log_product = 'gcp' AND {_OK} AND {_GCP_METHOD} = 'SetIamPolicy'
       AND coalesce(json_extract_string(extra, '$.privilegedRoleAdded'), '') = 'true' THEN 'priv_esc'
  WHEN log_product = 'gcp' AND {_OK} AND ({_GCP_METHOD} IN {_names(GCP_PERSISTENCE)}
       OR {_ACTION} = 'storage.hmacKeys.create'
       OR ({_GCP_SERVICE} = 'apikeys.googleapis.com' AND {_GCP_METHOD} = 'CreateKey')) THEN 'persistence'
  WHEN log_product = 'gcp' AND {_OK} AND {_GCP_METHOD} IN {_names(GCP_CREDENTIAL)} THEN 'credential'
  WHEN log_product = 'gcp' AND {_OK} AND {_ACTION} = 'storage.objects.get' THEN 'collection'
  WHEN log_product = 'gcp' AND ({_GCP_METHOD} IN {_names(GCP_RECON)}
       OR ({_GCP_SERVICE} IN {_names(GCP_RECON_SERVICES)}
           AND regexp_matches({_GCP_METHOD}, '^(List|Get|Search)'))) THEN 'recon'
  WHEN log_product IN {PLATFORM_SOURCES} THEN NULL
"""

# AI model use and the steps that unlock it, per cloud. Stolen keys are used to run paid
# models (LLMjacking): the caller checks which models it can reach, turns on access, takes
# keys or deploys a model, then invokes. Azure OpenAI data-plane logs carry no result, so
# an unknown outcome counts there.
AI_INVOKE = f"""(
  (log_product = 'aws' AND {_ACTION} IN ('InvokeModel', 'InvokeModelWithResponseStream', 'Converse', 'ConverseStream'))
  OR (log_product = 'azure' AND lower({_ACTION}) IN ('chatcompletions_create', 'completions_create',
      'embeddings_create', 'imagesgenerations_create', 'responses_create'))
  OR (log_product = 'gcp' AND {_GCP_SERVICE} IN ('aiplatform.googleapis.com', 'generativelanguage.googleapis.com')
      AND {_GCP_METHOD} IN ('Predict', 'RawPredict', 'StreamRawPredict', 'ServerStreamingPredict',
                           'GenerateContent', 'StreamGenerateContent'))
)"""
AI_SETUP = f"""(
  (log_product = 'aws' AND {_ACTION} IN ('ListFoundationModels', 'GetFoundationModelAvailability',
      'PutUseCaseForModelAccess', 'CreateFoundationModelAgreement', 'PutFoundationModelEntitlement',
      'ListFoundationModelAgreementOffers', 'GetModelInvocationLoggingConfiguration',
      'DeleteModelInvocationLoggingConfiguration'))
  OR (log_product = 'azure' AND upper({_ACTION}) IN ('MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION',
      'MICROSOFT.COGNITIVESERVICES/ACCOUNTS/REGENERATEKEY/ACTION',
      'MICROSOFT.COGNITIVESERVICES/ACCOUNTS/DEPLOYMENTS/WRITE',
      'MICROSOFT.COGNITIVESERVICES/ACCOUNTS/RAIPOLICIES/WRITE'))
  OR (log_product = 'gcp' AND (
      ({_GCP_METHOD} = 'EnableService' AND lower(coalesce(target_resource, ''))
          SIMILAR TO '.*/services/(aiplatform|generativelanguage)[.]googleapis[.]com')
      OR ({_GCP_SERVICE} = 'apikeys.googleapis.com' AND {_GCP_METHOD} = 'CreateKey')
      OR ({_GCP_SERVICE} = 'aiplatform.googleapis.com'
          AND {_GCP_METHOD} IN ('ListPublisherModels', 'GetPublisherModel', 'DeployModel'))))
)"""
AI_OUTCOME_OK = "(event_outcome = 'success' OR (log_product = 'azure' AND event_outcome = 'unknown'))"

# The Azure AI account an event touches, from its resource id. Management calls name the
# account or one of its deployments; data-plane calls name the account.
AZURE_AI_ACCOUNT = (
    "CASE WHEN log_product = 'azure' THEN nullif(regexp_extract(lower(coalesce(target_resource, '')), "
    "'^.*/providers/microsoft[.]cognitiveservices/accounts/[^/]+'), '') END"
)

# Azure OpenAI calls made with an account key name no caller; the account stands in for
# the identity so that its usual networks can be learnt.
AI_RESOURCE_IDENTITY = f"CASE WHEN {AZURE_AI_ACCOUNT} IS NOT NULL THEN 'resource:' || {AZURE_AI_ACCOUNT} END"


# One key per person or workload across sources. An AWS SSO session is named after the
# person's mail address, so it joins their Okta and Workspace activity. Any other assumed
# role session collapses to its role, because pipelines and instances get a new session
# name for every run.
PERSON_KEY = """
CASE
  WHEN nullif(user_name, '') IS NULL THEN NULL
  WHEN log_product = 'aws' AND position('/' IN user_name) > 0 AND split_part(user_name, '/', 2) LIKE '%@%'
    THEN lower(split_part(user_name, '/', 2))
  WHEN log_product = 'aws' AND position('/' IN user_name) > 0 THEN lower(split_part(user_name, '/', 1))
  ELSE lower(user_name)
END
"""

# The network an address belongs to: IPv4 /24, or the first four groups of IPv6.
NETWORK_KEY = """
CASE
  WHEN source_ip LIKE '%:%' THEN array_to_string(list_slice(string_split(source_ip, ':'), 1, 4), ':')
  ELSE array_to_string(list_slice(string_split(source_ip, '.'), 1, 3), '.')
END
"""
