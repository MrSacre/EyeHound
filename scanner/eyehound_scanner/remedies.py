# How to fix one attack path edge, by edge kind: shown with each item of a rule that reports edges (the report's
# finding card, the events' `remediation`), next to the rule's own remediation. A rule's `edge_remediation` replaces
# a line or adds one. Edge kinds with no line here keep the rule's remediation only: a line must be right or absent.
#
# Sources: each line follows the edge's BloodHound page
# (https://bloodhound.specterops.io/resources/edges/<edge-name-in-kebab-case>) and, when it names a setting, a command
# or a role, the page given above it. Change a line only with a source. Short names used below:
#   MDI = Defender for Identity assessments, https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/
#   KB5014754 = https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
#   KB4520412 = https://support.microsoft.com/en-us/topic/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412-ef185fb8-00f7-167d-744c-f299a66fc00a

FULL_ENFORCEMENT = "put the DCs in Full Enforcement mode for certificate mapping (KB5014754; the default since 2025)"

EDGE_REMEDIATION = {
    # AD rights on an object (its security descriptor, often inherited from an OU or a container)
    "GenericAll": "Remove the ACE granting the holder Full Control (GenericAll) on the target, or on the OU / container "
                  "it is inherited from.",
    "GenericWrite": "Remove the ACE granting the holder GenericWrite on the target, or on the parent it is inherited "
                    "from: it can write msDS-KeyCredentialLink, servicePrincipalName or a group's members.",
    "WriteDacl": "Remove the ACE granting the holder WriteDacl on the target: with it the holder can grant itself any "
                 "right, Full Control included.",
    "WriteOwner": "Remove the ACE granting the holder WriteOwner on the target, and check that the holder is not "
                  "already its owner: an owner can rewrite the permissions whatever the ACL says.",
    "WriteOwnerLimitedRights": "Remove the ACE granting the holder WriteOwner on the target, and review the target's "
                               "OWNER RIGHTS ACE: it gives the new owner rights an attacker can use.",
    "Owns": "Make a Tier Zero group the owner of the target and remove the holder's other ACEs on it: an owner can "
            "change the permissions whatever the ACL says.",
    "OwnsLimitedRights": "Make a Tier Zero group the owner of the target, or remove the rights its OWNER RIGHTS ACE "
                         "gives the owner.",
    "AllExtendedRights": "Remove the ACE granting the holder All Extended Rights on the target: on a user it resets "
                         "the password, on a computer it reads the LAPS password, on a domain it allows DCSync.",
    "ForceChangePassword": "Remove the holder's Reset Password right on the target, set on it or inherited from an "
                           "OU: delegations must not cover Tier Zero accounts.",
    "AddMember": "Remove the ACE letting the holder write the target group's members.",
    # https://learn.microsoft.com/en-us/windows/win32/adschema/r-self-membership
    "AddSelf": "Remove the ACE letting the holder add itself to the target group (Add/Remove self as member).",
    "AddKeyCredentialLink": "Remove the holder's write access to msDS-KeyCredentialLink on the target: it lets the "
                            "holder add a key and authenticate as the target (shadow credentials).",
    "WriteSPN": "Remove the holder's write access to servicePrincipalName on the target: it lets the holder set an SPN "
                "and Kerberoast the account.",
    # https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-account-restrictions
    "WriteAccountRestrictions": "Remove the holder's write access to the Account Restrictions property set of the "
                                "target: it includes msDS-AllowedToActOnBehalfOfOtherIdentity (resource-based "
                                "constrained delegation).",
    "AddAllowedToAct": "Remove the holder's write access to msDS-AllowedToActOnBehalfOfOtherIdentity on the target: "
                       "it lets the holder set up resource-based constrained delegation to it.",
    "WriteAltSecurityIdentities": "Remove the holder's write access to altSecurityIdentities on the target: it lets "
                                  "the holder map a certificate it holds to the target and authenticate as it (ESC14).",
    "WritePublicInformation": "Remove the holder's write access to the Public Information property set of the "
                              "target: it includes altSecurityIdentities (certificate mapping to the account).",
    "WriteGPLink": "Remove the holder's write access to gPLink on the target: it lets the holder link a GPO there, "
                   "which then applies to the Tier Zero objects below.",
    "GPLink": "The GPO is linked where Tier Zero objects live: only Tier Zero may edit it. Remove the edit rights of "
              "others on the GPO, or unlink it.",
    "MemberOf": "Remove the holder from the target group, or move the holder into Tier Zero if it needs the group.",
    "Contains": "The container's inheritable permissions and linked GPOs apply to the target: move Tier Zero objects "
                "into an OU that only Tier Zero controls.",
    # secrets the holder can read
    "ReadLAPSPassword": "Remove the holder's read access to the target's LAPS password attributes (ms-Mcs-AdmPwd, "
                        "msLAPS-Password, msLAPS-EncryptedPassword), and from the principals allowed to decrypt it.",
    # https://bloodhound.specterops.io/resources/edges/get-changes-in-filtered-set
    "SyncLAPSPassword": "Remove the holder's GetChanges and GetChangesInFilteredSet rights on the domain: together "
                        "they read LAPS passwords and other confidential attributes through DirSync.",
    # https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adserviceaccount
    "ReadGMSAPassword": "Remove the holder from the gMSA's PrincipalsAllowedToRetrieveManagedPassword: run "
                        "Set-ADServiceAccount with the remaining hosts only, the parameter replaces the whole list.",
    # https://learn.microsoft.com/en-us/powershell/module/activedirectory/uninstall-adserviceaccount
    "DumpSMSAPassword": "The standalone managed service account is installed on the holder computer: its admins can "
                        "read its password. Uninstall it there (Uninstall-ADServiceAccount), or treat the computer as "
                        "Tier Zero.",
    # MDI + "accounts" (Remove non-admin accounts with DCSync permissions), MDI + "hybrid-security"
    "DCSync": "Remove the holder's Replicating Directory Changes and Replicating Directory Changes All rights on the "
              "domain: only domain controllers need them, and Entra Connect's AD DS connector account with password "
              "hash sync.",
    # MDI + "accounts" (Unsecure SID History attributes)
    "HasSIDHistory": "Once the migration is over, remove the SID from the holder's sIDHistory (Set-ADUser <holder> "
                     "-Remove @{SIDHistory='<SID>'}): its Kerberos tickets carry every SID in it.",
    # delegation; https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adcomputer
    "AllowedToAct": "The holder is in the target's msDS-AllowedToActOnBehalfOfOtherIdentity: remove it (Set-ADComputer "
                    "<target> -PrincipalsAllowedToDelegateToAccount <the others>, or -Clear "
                    "msDS-AllowedToActOnBehalfOfOtherIdentity), or treat the holder as Tier Zero.",
    # MDI + "accounts" (Unsecure Kerberos delegation, Ensure privileged accounts are not delegated)
    "AllowedToDelegate": "Remove the target's service from the holder's msDS-AllowedToDelegateTo (constrained "
                         "delegation), or treat the holder as Tier Zero. Tier Zero accounts should be 'sensitive and "
                         "cannot be delegated' or in Protected Users.",
    "CoerceToTGT": "The holder has unconstrained delegation and is not a domain controller: a coerced DC sends it its "
                   "TGT. Set it to 'Trust this computer for delegation to specified services only', or treat it as "
                   "Tier Zero.",
    # local rights on a computer; https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups
    "AdminTo": "Remove the holder from the target's local Administrators group (or from the GPO that puts it there): "
               "Tier Zero computers are administered by Tier Zero only.",
    "CanRDP": "Remove the holder from the target's Remote Desktop Users group and from 'Allow log on through Remote "
              "Desktop Services': a logon on a Tier Zero computer can be escalated to the domain.",
    "CanPSRemote": "Remove the holder from the target's Remote Management Users group.",
    "ExecuteDCOM": "Remove the holder from the target's Distributed COM Users group.",
    "SQLAdmin": "If the holder is sysadmin on the target's SQL Server instance, remove that role: a sysadmin runs OS "
                "commands as the SQL service account. BloodHound stopped making this edge in 9.11 (an SPN is no proof).",
    # https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group
    "HasSession": "A Tier Zero account has a session on this computer outside Tier Zero: its admins may take the "
                  "credentials from memory. Use Tier Zero accounts on Tier Zero computers only, and put them in "
                  "Protected Users.",
    # NTLM relay. LDAP signing: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server
    # channel binding: KB4520412; SMB: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
    "CoerceAndRelayNTLMToSMB": "Require SMB signing on the target computer: its NTLM authentication can be relayed "
                               "to it.",
    "CoerceAndRelayNTLMToLDAP": "Require LDAP signing on the domain controllers ('Domain controller: LDAP server "
                                "signing requirements'), and stop the WebClient service where it is not needed.",
    "CoerceAndRelayNTLMToLDAPS": "Require LDAPS channel binding on the domain controllers (LdapEnforceChannelBinding "
                                 "= 2), and stop the WebClient service where it is not needed.",
    # https://support.microsoft.com/en-us/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429
    "CoerceAndRelayNTLMToADCS": "Require HTTPS and set Extended Protection for Authentication to Required on the CA's "
                                "web enrollment and enrollment web service, or turn NTLM off there (ESC8).",
    # AD CS: MDI + "certificates" (ESC1, ESC3, ESC4, ESC6, ESC7, ESC11)
    "CoerceAndRelayNTLMToADCSRPC": "Require encrypted certificate requests on the CA (certutil -setreg "
                                   "CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, then restart the CA) (ESC11).",
    "GoldenCert": "The holder hosts an enterprise CA: its admins can back up the CA key and forge a certificate for "
                  "any principal of the forest. Treat the CA host as Tier Zero.",
    "ManageCA": "Remove the holder's Manage CA right on the certification authority: a CA manager can turn on "
                "EDITF_ATTRIBUTESUBJECTALTNAME2 or make itself a CA officer (Manage Certificates).",
    "ManageCertificates": "Remove the holder's Issue and Manage Certificates right on the certification authority: it "
                          "can approve requests waiting for manager approval, certificates for other accounts included.",
    "ADCSESC1": "The holder can enroll in a template where the enrollee supplies the subject, with an authentication "
                "EKU: remove its Enroll right on the template, turn off 'Supply in the request', or require CA "
                "manager approval.",
    "ADCSESC3": "The holder can enroll in an enrollment agent template: remove its Enroll right there, or restrict "
                "enrollment agents on the CA.",
    "ADCSESC4": "The holder can change a certificate template: make a Tier Zero group its owner and remove the "
                "holder's control rights on it (GenericAll, WriteDacl, WriteOwner).",
    "ADCSESC6a": "The CA accepts a subject alternative name in any request: remove the flag (certutil -setreg "
                 "policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart the CA).",
    "ADCSESC6b": "The CA accepts a subject alternative name in any request: remove the flag (certutil -setreg "
                 "policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart the CA).",
    # mapping on the DCs: KB5014754
    "ADCSESC9a": "The template has no security extension (CT_FLAG_NO_SECURITY_EXTENSION): remove that flag, "
                 + FULL_ENFORCEMENT + ", and remove the holder's write access to userPrincipalName on the accounts "
                 "it controls.",
    "ADCSESC9b": "The template has no security extension (CT_FLAG_NO_SECURITY_EXTENSION): remove that flag, "
                 + FULL_ENFORCEMENT + ", and remove the holder's write access to dNSHostName on the computers it "
                 "controls.",
    "ADCSESC10a": "The DCs accept UPN certificate mapping over Schannel: remove the UPN bit (0x4) from "
                  "CertificateMappingMethods, and the holder's write access to userPrincipalName on the accounts it "
                  "controls.",
    "ADCSESC10b": "The DCs accept UPN certificate mapping over Schannel: remove the UPN bit (0x4) from "
                  "CertificateMappingMethods, and the holder's write access to dNSHostName on the computers it "
                  "controls.",
    # https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-oidtogrouplink
    "ADCSESC13": "The template's issuance policy is linked to a group (msDS-OIDToGroupLink): remove the holder's Enroll "
                 "right on the template, or the link.",
    # https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation (ESC16)
    "ADCSESC16": "The CA leaves the SID security extension out of every certificate: remove it from the list "
                 "(certutil -setreg policy\\DisableExtensionList -1.3.6.1.4.1.311.25.2, then restart the CA), and "
                 + FULL_ENFORCEMENT + ".",
    # trusts; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netdom-trust
    "SameForestTrust": "Domains of one forest trust each other implicitly, and SID filtering inside a forest is not "
                       "recommended: treat every domain of the forest as Tier Zero for the others.",
    "SpoofSIDHistory": "On the trusting side, turn SID filtering back on for the forest trust (netdom trust <trusting> "
                       "/domain:<trusted> /enablesidhistory:no), unless a migration still needs it.",
    "AbuseTGTDelegation": "On the trusting side, turn TGT delegation off on the forest trust (netdom trust <trusting> "
                          "/domain:<trusted> /enabletgtdelegation:no).",
    "DCFor": "The holder is a domain controller of the domain: treat it as Tier Zero.",
    # hybrid; https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices
    "SyncedToEntraUser": "The AD account is synchronized to a Tier Zero Entra account: with password hash sync, "
                         "pass-through authentication or seamless SSO, whoever controls it in AD signs in as the Entra "
                         "one. Use cloud-only accounts for Entra admin roles.",
    "SyncedToADUser": "The Entra account is linked to a Tier Zero AD account: with password writeback it can sign in "
                      "as it. Leave Tier Zero AD accounts out of Entra Connect's synchronization scope.",
    # Entra ID: https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference
    # and privileged-roles-permissions, groups-concept, admin-units-restricted-management (same folder)
    "AZGlobalAdmin": "Remove the Global Administrator role from the holder unless it is one of the few admins who need "
                     "it: Microsoft advises fewer than five, cloud-only accounts, MFA, assigned through PIM.",
    "AZPrivilegedRoleAdmin": "Remove the Privileged Role Administrator role from the holder: it can assign any role, "
                             "Global Administrator included.",
    "AZPrivilegedAuthAdmin": "Remove the Privileged Authentication Administrator role from the holder: it can reset "
                             "the password and MFA of any user, admins included.",
    "AZHasRole": "Remove the directory role assignment from the holder (or make it eligible through PIM) unless the "
                 "holder is Tier Zero.",
    "AZRoleEligible": "Remove the holder's PIM eligibility for the role, or treat the holder as Tier Zero.",
    "AZRoleApprover": "Only Tier Zero should approve activations of a privileged role: remove the holder from the "
                      "role's PIM approvers.",
    "AZMemberOf": "Remove the holder from the group: the group holds a privileged role.",
    "AZOwns": "Remove the holder from the target's owners: an owner can abuse the object in almost any way, so owners "
              "of privileged groups, applications and service principals are Tier Zero.",
    "AZAddMembers": "Remove the holder's right to add members to the target group. A group holding a privileged role "
                    "should be role-assignable (a new group: an existing one cannot be converted).",
    "AZAddOwner": "The holder has Hybrid Identity Administrator, Partner Tier1 or Tier2 Support, or Directory "
                  "Synchronization Accounts: these roles add owners to every application. Remove the role.",
    "AZAddSecret": "Remove the holder's right to add credentials to the target application / service principal "
                   "(Application Administrator, Cloud Application Administrator, owner): it then signs in as the "
                   "application.",
    "AZAppAdmin": "Remove the Application Administrator role from the holder: it can add credentials to any "
                  "application and sign in as it.",
    "AZCloudAppAdmin": "Remove the Cloud Application Administrator role from the holder: it can add credentials to any "
                       "application and sign in as it.",
    "AZResetPassword": "Remove the role that lets the holder reset the target's password (Helpdesk, Password, User, "
                       "Authentication or Privileged Authentication Administrator); put privileged accounts in a "
                       "restricted management administrative unit.",
    # Microsoft Graph application permissions: https://learn.microsoft.com/en-us/graph/permissions-reference
    "AZMGAddMember": "Remove the Microsoft Graph application permissions that let the holder add group members "
                     "(GroupMember.ReadWrite.All, Group.ReadWrite.All, Directory.ReadWrite.All, "
                     "RoleManagement.ReadWrite.Directory).",
    "AZMGAddOwner": "Remove the Microsoft Graph application permissions that let the holder add owners "
                    "(Application.ReadWrite.All, Group.ReadWrite.All, Directory.ReadWrite.All, "
                    "ServicePrincipalEndpoint.ReadWrite.All, RoleManagement.ReadWrite.Directory).",
    "AZMGAddSecret": "Remove the Microsoft Graph application permissions Application.ReadWrite.All and "
                     "RoleManagement.ReadWrite.Directory from the holder: it can add credentials to any application.",
    "AZMGGrantAppRoles": "Remove the Microsoft Graph application permissions AppRoleAssignment.ReadWrite.All and "
                         "RoleManagement.ReadWrite.Directory from the holder: it can grant itself any permission or "
                         "role.",
    "AZMGGrantRole": "Remove the Microsoft Graph application permission RoleManagement.ReadWrite.Directory from the "
                     "holder: it can grant itself any directory role.",
    # Microsoft Graph application permissions held by a service principal (entra-foreign-apps-privileged)
    **{"AZMG" + p.replace(".", "_"): f"Remove the Microsoft Graph application permission {p} from the service "
                                     "principal, or delete the application if it is unused."
       for p in ("AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All", "Directory.ReadWrite.All",
                 "GroupMember.ReadWrite.All", "Group.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
                 "ServicePrincipalEndpoint.ReadWrite.All")},
    # Azure: https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles (and its category
    # pages), https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide
    "AZUserAccessAdministrator": "Remove the holder's User Access Administrator role assignment at that scope: it can "
                                 "grant itself any Azure role.",
    "AZOwner": "Remove the holder's Owner role assignment on the target: it can do what a Contributor does and assign "
               "Azure roles on it.",
    "AZContributor": "Remove the holder's Contributor role assignment on the target: it can run code on it, and on a "
                     "Key Vault using access policies grant itself access to the secrets.",
    "AZVMContributor": "Remove the holder's Virtual Machine Contributor role assignment: it can run commands on the VM "
                       "as SYSTEM.",
    "AZVMAdminLogin": "Remove the holder's Virtual Machine Administrator Login role assignment: on a VM that allows "
                      "Microsoft Entra sign-in, it logs in as a local administrator.",
    "AZAvereContributor": "Remove the holder's Avere Contributor role assignment: it can run commands on the VMs in "
                          "scope or reset their administrator password.",
    "AZKeyVaultContributor": "Remove the holder's Key Vault Contributor role assignment: on a vault using access "
                             "policies, it can change the policy and grant itself access to the secrets.",
    "AZGetSecrets": "Remove the holder's access to the vault's secrets (access policy or Key Vault role), and any role "
                    "of it that can change the vault's access policy.",
    "AZGetKeys": "Remove the holder's access to the vault's keys (access policy or Key Vault role), and any role of it "
                 "that can change the vault's access policy.",
    "AZGetCertificates": "Remove the holder's access to the vault's certificates (access policy or Key Vault role), and "
                         "any role of it that can change the vault's access policy.",
    "AZWebsiteContributor": "Remove the holder's Website Contributor role assignment: it can run commands on the web "
                            "app and use the app's managed identity, if it has one.",
    "AZLogicAppContributor": "Remove the holder's Logic App Contributor role assignment: it can change the logic app "
                             "to hand over the app's managed identity token, if it has one.",
    "AZAutomationContributor": "Remove the holder's Automation Contributor role assignment: it can run runbooks, and "
                               "use the automation account's managed identity, if it has one.",
    "AZAKSContributor": "Remove the holder's Azure Kubernetes Service Contributor role assignment: it can get the "
                        "cluster's admin credentials and run commands on its nodes.",
    "AZManagedIdentity": "The resource runs as this managed identity: whoever can change the resource acts as it. "
                         "Remove the identity's privileged Azure roles and Entra / Graph permissions, or restrict who "
                         "manages the resource.",
    "AZExecuteCommand": "Remove the holder's Intune Administrator role (Entra ID): it can push scripts to Intune "
                        "managed Windows devices, which run them as SYSTEM by default.",
    "AZContains": "Roles assigned on the parent scope (management group, subscription, resource group) are inherited "
                  "by the target: remove or narrow the privileged role assignments there.",
}


def remedy(rule, edge):
    # the line for this edge: the rule's own first, then the built-in one; None when neither has one
    if not edge:
        return None
    return (rule.get("edge_remediation") or {}).get(edge) or EDGE_REMEDIATION.get(edge)
