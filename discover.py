#!/usr/bin/env python3
"""Multi-account, multi-region AWS architecture & ISO 27001 baseline discovery.

Tailored for discovering existing AWS Organizations, networking, SageMaker,
storage/KMS/Object Lock, transfer/app services, and ISO 27001 security controls.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def safe_call(fn, *args, errors: list[dict[str, str]], context: str, default: Any = None, **kwargs) -> Any:
    """Execute a boto3 call, recording any permission/API errors instead of crashing."""
    try:
        return fn(*args, **kwargs)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        errors.append({"context": context, "code": code, "message": msg})
        return default
    except BotoCoreError as exc:
        errors.append({"context": context, "code": "BotoCoreError", "message": str(exc)})
        return default


def get_session(profile: str | None) -> boto3.Session:
    return boto3.Session(profile_name=profile) if profile else boto3.Session()


def assume_role_session(
    base_session: boto3.Session, account_id: str, role_name: str, errors: list[dict[str, str]]
) -> boto3.Session | None:
    sts = base_session.client("sts")
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    resp = safe_call(
        sts.assume_role,
        RoleArn=role_arn,
        RoleSessionName="aws-discovery-readonly",
        errors=errors,
        context=f"sts:AssumeRole ({role_arn})",
    )
    if not resp:
        return None
    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def get_enabled_regions(session: boto3.Session, errors: list[dict[str, str]]) -> list[str]:
    ec2 = session.client("ec2", region_name="us-east-1")
    resp = safe_call(
        ec2.describe_regions,
        Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}],
        errors=errors,
        context="ec2:DescribeRegions",
    )
    if not resp:
        return [session.region_name or "us-east-1"]
    return sorted(r["RegionName"] for r in resp.get("Regions", []))


def discover_org_governance(session: boto3.Session, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Discover AWS Organizations structure, SCPs, Delegated Admins, and Control Tower."""
    org = session.client("organizations", region_name="us-east-1")
    org_resp = safe_call(org.describe_organization, errors=errors, context="organizations:DescribeOrganization", default={})
    org_info = org_resp.get("Organization") if org_resp else None

    if not org_info:
        return {
            "in_organization": False,
            "organization_id": None,
            "management_account_id": None,
            "feature_set": None,
            "ous": [],
            "scps": [],
            "delegated_admins": [],
            "control_tower_detected": False,
        }

    roots_resp = safe_call(org.list_roots, errors=errors, context="organizations:ListRoots", default={})
    ous: list[dict[str, str]] = []
    for root in roots_resp.get("Roots", []):
        ou_resp = safe_call(
            org.list_organizational_units_for_parent,
            ParentId=root["Id"],
            errors=errors,
            context=f"organizations:ListOUs({root['Id']})",
            default={},
        )
        for ou in ou_resp.get("OrganizationalUnits", []):
            ous.append({"id": ou["Id"], "name": ou["Name"], "parent_id": root["Id"]})

    scps_resp = safe_call(
        org.list_policies,
        Filter="SERVICE_CONTROL_POLICY",
        errors=errors,
        context="organizations:ListPolicies(SCP)",
        default={},
    )
    scps = [
        {"id": p["Id"], "name": p["Name"], "aws_managed": p.get("AwsManaged", False)}
        for p in scps_resp.get("Policies", [])
    ]

    da_resp = safe_call(
        org.list_delegated_administrators,
        errors=errors,
        context="organizations:ListDelegatedAdministrators",
        default={},
    )
    delegated_admins = [
        {"account_id": d["Id"], "name": d.get("Name"), "email": d.get("Email")}
        for d in da_resp.get("DelegatedAdministrators", [])
    ]

    # Heuristic Control Tower detection (SCP names or Control Tower API)
    ct_detected = any("controltower" in s["name"].lower() or "aws-guardrails" in s["name"].lower() for s in scps)
    if not ct_detected:
        ct = session.client("controltower", region_name="us-east-1")
        lz_resp = safe_call(ct.list_landing_zones, errors=errors, context="controltower:ListLandingZones", default={})
        if lz_resp and lz_resp.get("landingZones"):
            ct_detected = True

    return {
        "in_organization": True,
        "organization_id": org_info.get("Id"),
        "management_account_id": org_info.get("MasterAccountId"),
        "feature_set": org_info.get("FeatureSet"),
        "ous": ous,
        "scps": scps,
        "delegated_admins": delegated_admins,
        "control_tower_detected": ct_detected,
    }


def discover_iam_and_global(session: boto3.Session, errors: list[dict[str, str]]) -> dict[str, Any]:
    iam = session.client("iam")
    summary_resp = safe_call(iam.get_account_summary, errors=errors, context="iam:GetAccountSummary", default={})
    summary = summary_resp.get("SummaryMap", {})

    pw_resp = safe_call(iam.get_account_password_policy, errors=errors, context="iam:GetAccountPasswordPolicy", default={})
    pw_policy = pw_resp.get("PasswordPolicy") if pw_resp else None

    users_resp = safe_call(iam.list_users, errors=errors, context="iam:ListUsers", default={})
    users = []
    for u in users_resp.get("Users", []):
        mfa = safe_call(iam.list_mfa_devices, UserName=u["UserName"], errors=errors, context=f"iam:ListMFADevices({u['UserName']})", default={})
        keys = safe_call(iam.list_access_keys, UserName=u["UserName"], errors=errors, context=f"iam:ListAccessKeys({u['UserName']})", default={})
        active_keys = [k for k in keys.get("AccessKeyMetadata", []) if k.get("Status") == "Active"]
        users.append({
            "username": u["UserName"],
            "mfa_enabled": len(mfa.get("MFADevices", [])) > 0,
            "active_access_keys": len(active_keys),
            "password_last_used": u["PasswordLastUsed"].isoformat() if u.get("PasswordLastUsed") else None,
        })

    # Control Tower execution role check in member accounts
    ct_role_resp = safe_call(iam.get_role, RoleName="AWSControlTowerExecution", errors=errors, context="iam:GetRole(AWSControlTowerExecution)", default=None)
    has_ct_execution_role = ct_role_resp is not None

    # Route 53 Hosted Zones
    r53 = session.client("route53")
    zones_resp = safe_call(r53.list_hosted_zones, errors=errors, context="route53:ListHostedZones", default={})
    hosted_zones = [
        {"name": z["Name"], "id": z["Id"], "private": z.get("Config", {}).get("PrivateZone", False)}
        for z in zones_resp.get("HostedZones", [])
    ]

    # S3 Buckets (global list + per-bucket metadata including KMS & Object Lock)
    s3 = session.client("s3")
    buckets_resp = safe_call(s3.list_buckets, errors=errors, context="s3:ListBuckets", default={})
    buckets = []
    for b in buckets_resp.get("Buckets", []):
        name = b["Name"]
        loc = safe_call(s3.get_bucket_location, Bucket=name, errors=errors, context=f"s3:GetBucketLocation({name})", default={})
        region = (loc.get("LocationConstraint") or "us-east-1") if loc else "unknown"

        pab = safe_call(s3.get_public_access_block, Bucket=name, errors=errors, context=f"s3:GetPublicAccessBlock({name})", default={})
        pab_cfg = pab.get("PublicAccessBlockConfiguration", {}) if pab else {}
        all_blocked = all(
            pab_cfg.get(k, False)
            for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        )

        enc = safe_call(s3.get_bucket_encryption, Bucket=name, errors=errors, context=f"s3:GetBucketEncryption({name})", default={})
        enc_rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", []) if enc else []
        enc_default = enc_rules[0].get("ApplyServerSideEncryptionByDefault", {}) if enc_rules else {}
        enc_algo = enc_default.get("SSEAlgorithm")
        kms_key_id = enc_default.get("KMSMasterKeyID")

        ver = safe_call(s3.get_bucket_versioning, Bucket=name, errors=errors, context=f"s3:GetBucketVersioning({name})", default={})
        obj_lock = safe_call(s3.get_object_lock_configuration, Bucket=name, errors=errors, context=f"s3:GetObjectLockConfiguration({name})", default={})
        lock_enabled = bool(obj_lock and obj_lock.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled")

        buckets.append({
            "name": name,
            "region": region,
            "public_access_blocked": all_blocked,
            "encryption": enc_algo or "None/Default",
            "kms_key_id": kms_key_id,
            "versioning": ver.get("Status", "Disabled") if ver else "Unknown",
            "object_lock_enabled": lock_enabled,
        })

    return {
        "root_mfa_enabled": bool(summary.get("AccountMFAEnabled", 0)),
        "roles_count": summary.get("Roles", 0),
        "users_count": len(users),
        "users_without_mfa": [u["username"] for u in users if not u["mfa_enabled"]],
        "users": users,
        "password_policy_configured": pw_policy is not None,
        "password_policy": pw_policy,
        "has_control_tower_execution_role": has_ct_execution_role,
        "hosted_zones": hosted_zones,
        "s3_buckets": buckets,
    }


def discover_region(session: boto3.Session, region: str, errors: list[dict[str, str]]) -> dict[str, Any]:
    ctx = f"[{region}]"

    # Security baselines
    ct = session.client("cloudtrail", region_name=region)
    trails_resp = safe_call(ct.describe_trails, includeShadowTrails=False, errors=errors, context=f"{ctx} cloudtrail:DescribeTrails", default={})
    trails = [
        {
            "name": t.get("Name"),
            "multi_region": t.get("IsMultiRegionTrail", False),
            "log_validation": t.get("LogFileValidationEnabled", False),
            "kms_encrypted": bool(t.get("KmsKeyId")),
            "s3_bucket": t.get("S3BucketName"),
        }
        for t in trails_resp.get("trailList", [])
    ]

    cfg = session.client("config", region_name=region)
    rec_resp = safe_call(cfg.describe_configuration_recorders, errors=errors, context=f"{ctx} config:DescribeConfigurationRecorders", default={})
    rec_status_resp = safe_call(cfg.describe_configuration_recorder_status, errors=errors, context=f"{ctx} config:DescribeConfigurationRecorderStatus", default={})
    recorders = rec_resp.get("ConfigurationRecorders", [])
    statuses = {s["name"]: s.get("recording", False) for s in rec_status_resp.get("ConfigurationRecorderStatuses", [])}
    config_recording = any(statuses.get(r["name"], False) for r in recorders)

    gd = session.client("guardduty", region_name=region)
    gd_resp = safe_call(gd.list_detectors, errors=errors, context=f"{ctx} guardduty:ListDetectors", default={})
    guardduty_enabled = len(gd_resp.get("DetectorIds", [])) > 0

    sh = session.client("securityhub", region_name=region)
    sh_resp = safe_call(sh.describe_hub, errors=errors, context=f"{ctx} securityhub:DescribeHub", default=None)
    securityhub_enabled = sh_resp is not None

    # Networking (VPCs, Subnets, Route Tables, NAT GWs, VPC Endpoints, TGWs, Peering, SGs)
    ec2 = session.client("ec2", region_name=region)
    vpcs_resp = safe_call(ec2.describe_vpcs, errors=errors, context=f"{ctx} ec2:DescribeVpcs", default={})
    fl_resp = safe_call(ec2.describe_flow_logs, errors=errors, context=f"{ctx} ec2:DescribeFlowLogs", default={})
    flow_log_resources = {fl.get("ResourceId") for fl in fl_resp.get("FlowLogs", [])}

    vpcs = [
        {
            "vpc_id": v["VpcId"],
            "name": next((t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"), ""),
            "cidr": v.get("CidrBlock"),
            "is_default": v.get("IsDefault", False),
            "flow_logs_enabled": v["VpcId"] in flow_log_resources,
        }
        for v in vpcs_resp.get("Vpcs", [])
    ]

    subnets_resp = safe_call(ec2.describe_subnets, errors=errors, context=f"{ctx} ec2:DescribeSubnets", default={})
    subnets = [
        {
            "subnet_id": s["SubnetId"],
            "vpc_id": s["VpcId"],
            "cidr": s["CidrBlock"],
            "az": s["AvailabilityZone"],
            "map_public_ip": s.get("MapPublicIpOnLaunch", False),
            "name": next((t["Value"] for t in s.get("Tags", []) if t["Key"] == "Name"), ""),
        }
        for s in subnets_resp.get("Subnets", [])
    ]

    rts_resp = safe_call(ec2.describe_route_tables, errors=errors, context=f"{ctx} ec2:DescribeRouteTables", default={})
    route_tables = []
    for rt in rts_resp.get("RouteTables", []):
        targets = []
        for route in rt.get("Routes", []):
            dest = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock") or route.get("DestinationPrefixListId")
            tgt = route.get("GatewayId") or route.get("NatGatewayId") or route.get("TransitGatewayId") or route.get("VpcPeeringConnectionId") or "other"
            if tgt != "local":
                targets.append(f"{dest}->{tgt}")
        route_tables.append({
            "route_table_id": rt["RouteTableId"],
            "vpc_id": rt["VpcId"],
            "associated_subnets": [a.get("SubnetId") for a in rt.get("Associations", []) if a.get("SubnetId")],
            "is_main": any(a.get("Main", False) for a in rt.get("Associations", [])),
            "non_local_routes": targets,
        })

    nat_resp = safe_call(ec2.describe_nat_gateways, errors=errors, context=f"{ctx} ec2:DescribeNatGateways", default={})
    nat_gateways = [
        {"nat_gateway_id": n["NatGatewayId"], "vpc_id": n.get("VpcId"), "subnet_id": n.get("SubnetId"), "state": n.get("State")}
        for n in nat_resp.get("NatGateways", [])
        if n.get("State") != "deleted"
    ]

    vpce_resp = safe_call(ec2.describe_vpc_endpoints, errors=errors, context=f"{ctx} ec2:DescribeVpcEndpoints", default={})
    vpc_endpoints = [
        {"endpoint_id": e["VpcEndpointId"], "vpc_id": e["VpcId"], "service": e["ServiceName"], "type": e.get("VpcEndpointType"), "state": e.get("State")}
        for e in vpce_resp.get("VpcEndpoints", [])
    ]

    tgw_resp = safe_call(ec2.describe_transit_gateways, errors=errors, context=f"{ctx} ec2:DescribeTransitGateways", default={})
    transit_gateways = [{"tgw_id": t["TransitGatewayId"], "state": t.get("State")} for t in tgw_resp.get("TransitGateways", [])]

    pcx_resp = safe_call(ec2.describe_vpc_peering_connections, errors=errors, context=f"{ctx} ec2:DescribeVpcPeeringConnections", default={})
    vpc_peerings = [
        {"peering_id": p["VpcPeeringConnectionId"], "status": p.get("Status", {}).get("Code")}
        for p in pcx_resp.get("VpcPeeringConnections", [])
    ]

    sgs_resp = safe_call(ec2.describe_security_groups, errors=errors, context=f"{ctx} ec2:DescribeSecurityGroups", default={})
    open_sgs = []
    for sg in sgs_resp.get("SecurityGroups", []):
        open_rules = []
        for perm in sg.get("IpPermissions", []):
            cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
            cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if cidrs:
                from_p = perm.get("FromPort", "All")
                to_p = perm.get("ToPort", "All")
                proto = perm.get("IpProtocol", "All")
                open_rules.append(f"{proto}:{from_p}-{to_p} ({', '.join(cidrs)})")
        if open_rules:
            open_sgs.append({
                "group_id": sg["GroupId"],
                "group_name": sg.get("GroupName"),
                "vpc_id": sg.get("VpcId"),
                "open_ingress": open_rules,
            })

    # KMS CMKs
    kms = session.client("kms", region_name=region)
    keys_resp = safe_call(kms.list_keys, errors=errors, context=f"{ctx} kms:ListKeys", default={})
    cmks = []
    for k in keys_resp.get("Keys", []):
        kid = k["KeyId"]
        meta = safe_call(kms.describe_key, KeyId=kid, errors=errors, context=f"{ctx} kms:DescribeKey({kid})", default={})
        km = meta.get("KeyMetadata", {}) if meta else {}
        if km.get("KeyManager") == "CUSTOMER" and km.get("KeyState") == "Enabled":
            rot = safe_call(kms.get_key_rotation_status, KeyId=kid, errors=errors, context=f"{ctx} kms:GetKeyRotationStatus({kid})", default={})
            cmks.append({"key_id": kid, "rotation_enabled": rot.get("KeyRotationEnabled", False) if rot else False})

    # SageMaker (Domains & Notebook Instances)
    sm = session.client("sagemaker", region_name=region)
    sm_domains_resp = safe_call(sm.list_domains, errors=errors, context=f"{ctx} sagemaker:ListDomains", default={})
    sm_domains = []
    for d in sm_domains_resp.get("Domains", []):
        desc = safe_call(sm.describe_domain, DomainId=d["DomainId"], errors=errors, context=f"{ctx} sagemaker:DescribeDomain({d['DomainId']})", default={})
        sm_domains.append({
            "domain_id": d["DomainId"],
            "domain_name": d.get("DomainName"),
            "status": d.get("Status"),
            "vpc_id": desc.get("VpcId") if desc else None,
            "subnet_ids": desc.get("SubnetIds", []) if desc else [],
            "app_network_access_type": desc.get("AppNetworkAccessType") if desc else None,
            "kms_key_id": desc.get("KmsKeyId") if desc else None,
            "default_execution_role": desc.get("DefaultUserSettings", {}).get("ExecutionRole") if desc else None,
        })

    sm_nb_resp = safe_call(sm.list_notebook_instances, errors=errors, context=f"{ctx} sagemaker:ListNotebookInstances", default={})
    sm_notebooks = []
    for nb in sm_nb_resp.get("NotebookInstances", []):
        nb_desc = safe_call(sm.describe_notebook_instance, NotebookInstanceName=nb["NotebookInstanceName"], errors=errors, context=f"{ctx} sagemaker:DescribeNotebookInstance({nb['NotebookInstanceName']})", default={})
        sm_notebooks.append({
            "name": nb["NotebookInstanceName"],
            "status": nb.get("NotebookInstanceStatus"),
            "instance_type": nb.get("InstanceType"),
            "subnet_id": nb_desc.get("SubnetId") if nb_desc else None,
            "security_groups": nb_desc.get("SecurityGroups", []) if nb_desc else [],
            "direct_internet_access": nb_desc.get("DirectInternetAccess") if nb_desc else None,
            "role_arn": nb_desc.get("RoleArn") if nb_desc else None,
            "kms_key_id": nb_desc.get("KmsKeyId") if nb_desc else None,
        })

    # ECR Repositories (for approved/scanned images requirement)
    ecr = session.client("ecr", region_name=region)
    ecr_resp = safe_call(ecr.describe_repositories, errors=errors, context=f"{ctx} ecr:DescribeRepositories", default={})
    ecr_repos = [
        {
            "name": r["repositoryName"],
            "scan_on_push": r.get("imageScanningConfiguration", {}).get("scanOnPush", False),
            "encryption": r.get("encryptionConfiguration", {}).get("encryptionType", "AES256"),
        }
        for r in ecr_resp.get("repositories", [])
    ]

    # Identity & App Services (Transfer Family, Cognito, API Gateway, Lambda, EC2, SSO)
    xfer = session.client("transfer", region_name=region)
    xfer_resp = safe_call(xfer.list_servers, errors=errors, context=f"{ctx} transfer:ListServers", default={})
    transfer_servers = [
        {"server_id": s["ServerId"], "state": s.get("State"), "endpoint_type": s.get("EndpointType"), "idp_type": s.get("IdentityProviderType")}
        for s in xfer_resp.get("Servers", [])
    ]

    cognito = session.client("cognito-idp", region_name=region)
    cog_resp = safe_call(cognito.list_user_pools, MaxResults=50, errors=errors, context=f"{ctx} cognito-idp:ListUserPools", default={})
    cognito_pools = [{"id": p["Id"], "name": p["Name"]} for p in cog_resp.get("UserPools", [])]

    sso_admin = session.client("sso-admin", region_name=region)
    sso_resp = safe_call(sso_admin.list_instances, errors=errors, context=f"{ctx} sso-admin:ListInstances", default={})
    sso_instances = [{"instance_arn": i["InstanceArn"], "identity_store_id": i["IdentityStoreId"]} for i in sso_resp.get("Instances", [])]

    apigw = session.client("apigatewayv2", region_name=region)
    api_resp = safe_call(apigw.get_apis, errors=errors, context=f"{ctx} apigatewayv2:GetApis", default={})
    apis_v2 = [{"api_id": a["ApiId"], "name": a.get("Name"), "protocol": a.get("ProtocolType")} for a in api_resp.get("Items", [])]

    lam = session.client("lambda", region_name=region)
    lam_resp = safe_call(lam.list_functions, errors=errors, context=f"{ctx} lambda:ListFunctions", default={})
    lambda_count = len(lam_resp.get("Functions", []))

    ec2_inst_resp = safe_call(ec2.describe_instances, errors=errors, context=f"{ctx} ec2:DescribeInstances", default={})
    ec2_instances = [
        {
            "instance_id": inst["InstanceId"],
            "state": inst.get("State", {}).get("Name"),
            "type": inst.get("InstanceType"),
            "vpc_id": inst.get("VpcId"),
            "subnet_id": inst.get("SubnetId"),
            "name": next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), ""),
        }
        for res in ec2_inst_resp.get("Reservations", [])
        for inst in res.get("Instances", [])
    ]

    return {
        "region": region,
        "cloudtrail_trails": trails,
        "config_recording": config_recording,
        "guardduty_enabled": guardduty_enabled,
        "securityhub_enabled": securityhub_enabled,
        "vpcs": vpcs,
        "subnets": subnets,
        "route_tables": route_tables,
        "nat_gateways": nat_gateways,
        "vpc_endpoints": vpc_endpoints,
        "transit_gateways": transit_gateways,
        "vpc_peerings": vpc_peerings,
        "open_security_groups": open_sgs,
        "kms_cmks": cmks,
        "sagemaker_domains": sm_domains,
        "sagemaker_notebooks": sm_notebooks,
        "ecr_repositories": ecr_repos,
        "transfer_servers": transfer_servers,
        "cognito_user_pools": cognito_pools,
        "sso_instances": sso_instances,
        "apigateway_v2_apis": apis_v2,
        "lambda_count": lambda_count,
        "ec2_instances": ec2_instances,
    }


def discover_account(
    session: boto3.Session,
    account_id: str,
    account_name: str,
    regions: list[str] | None,
    all_regions: bool,
    org_governance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    sts = session.client("sts")
    ident = safe_call(sts.get_caller_identity, errors=errors, context="sts:GetCallerIdentity", default={})

    if all_regions:
        target_regions = get_enabled_regions(session, errors)
    elif regions:
        target_regions = regions
    else:
        target_regions = [session.region_name or "us-east-1"]

    if org_governance is None:
        org_governance = discover_org_governance(session, errors)

    global_data = discover_iam_and_global(session, errors)
    regional_data = [discover_region(session, r, errors) for r in target_regions]

    return {
        "account_id": account_id,
        "account_name": account_name,
        "caller_arn": ident.get("Arn", "unknown"),
        "scanned_regions": target_regions,
        "organization": org_governance,
        "global": global_data,
        "regions": regional_data,
        "errors": errors,
    }


def badge(ok: bool, yes: str = "PASS", no: str = "MISSING") -> str:
    cls = "badge-ok" if ok else "badge-warn"
    return f'<span class="badge {cls}">{html.escape(yes if ok else no)}</span>'


def render_account_section_html(acct: dict[str, Any]) -> str:
    g = acct["global"]
    org = acct.get("organization", {})
    any_ct = any(len(r["cloudtrail_trails"]) > 0 for r in acct["regions"])
    any_cfg = any(r["config_recording"] for r in acct["regions"])
    any_gd = any(r["guardduty_enabled"] for r in acct["regions"])
    any_sh = any(r["securityhub_enabled"] for r in acct["regions"])

    s3_rows = "".join(
        f"<tr><td>{html.escape(b['name'])}</td><td>{html.escape(b['region'])}</td>"
        f"<td>{badge(b['public_access_blocked'], 'Blocked', 'Open/Partial')}</td>"
        f"<td>{html.escape(b['encryption'])}{' (KMS)' if b.get('kms_key_id') else ''}</td>"
        f"<td>{html.escape(b['versioning'])}</td>"
        f"<td>{badge(b.get('object_lock_enabled', False), 'Enabled', 'Off')}</td></tr>"
        for b in g["s3_buckets"]
    ) or "<tr><td colspan='6'>No S3 buckets found</td></tr>"

    vpc_rows = ""
    sg_rows = ""
    net_extra_rows = ""
    sm_rows = ""
    app_rows = ""

    for r in acct["regions"]:
        reg = r["region"]
        for v in r["vpcs"]:
            vpc_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>{html.escape(v['vpc_id'])}</td>"
                f"<td>{html.escape(v['name'])}</td><td>{html.escape(str(v['cidr']))}</td>"
                f"<td>{'Yes' if v['is_default'] else 'No'}</td>"
                f"<td>{badge(v['flow_logs_enabled'], 'Enabled', 'Disabled')}</td></tr>"
            )
        for sg in r["open_security_groups"]:
            sg_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>{html.escape(sg['group_id'])}</td>"
                f"<td>{html.escape(str(sg['group_name']))}</td>"
                f"<td>{html.escape('; '.join(sg['open_ingress']))}</td></tr>"
            )
        if r["nat_gateways"] or r["vpc_endpoints"] or r["transit_gateways"] or r["vpc_peerings"]:
            net_extra_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>{len(r['nat_gateways'])}</td>"
                f"<td>{len(r['vpc_endpoints'])}</td><td>{len(r['transit_gateways'])}</td>"
                f"<td>{len(r['vpc_peerings'])}</td></tr>"
            )
        for d in r["sagemaker_domains"]:
            sm_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>Domain</td><td>{html.escape(str(d['domain_name'] or d['domain_id']))}</td>"
                f"<td>{html.escape(str(d['vpc_id']))}</td><td>{html.escape(str(d['app_network_access_type']))}</td>"
                f"<td>{'Yes' if d['kms_key_id'] else 'No'}</td></tr>"
            )
        for nb in r["sagemaker_notebooks"]:
            sm_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>Notebook</td><td>{html.escape(nb['name'])}</td>"
                f"<td>{html.escape(str(nb['subnet_id']))}</td><td>DirectNet: {html.escape(str(nb['direct_internet_access']))}</td>"
                f"<td>{'Yes' if nb['kms_key_id'] else 'No'}</td></tr>"
            )
        if (
            r["transfer_servers"]
            or r["cognito_user_pools"]
            or r["sso_instances"]
            or r["apigateway_v2_apis"]
            or r["lambda_count"]
            or r["ec2_instances"]
            or r["ecr_repositories"]
        ):
            app_rows += (
                f"<tr><td>{html.escape(reg)}</td><td>{len(r['transfer_servers'])}</td>"
                f"<td>{len(r['cognito_user_pools'])}</td><td>{len(r['sso_instances'])}</td>"
                f"<td>{len(r['apigateway_v2_apis'])}</td><td>{r['lambda_count']}</td>"
                f"<td>{len(r['ec2_instances'])}</td><td>{len(r['ecr_repositories'])}</td></tr>"
            )

    err_rows = "".join(
        f"<tr><td>{html.escape(e['context'])}</td><td>{html.escape(e['code'])}</td><td>{html.escape(e['message'])}</td></tr>"
        for e in acct["errors"]
    )

    return f"""
    <section class="card">
      <h2>Account: {html.escape(acct['account_name'])} ({html.escape(acct['account_id'])})</h2>
      <p class="meta">Caller: <code>{html.escape(acct['caller_arn'])}</code> | Regions scanned: {len(acct['scanned_regions'])} | In Org: {'Yes (' + html.escape(str(org.get('organization_id'))) + ')' if org.get('in_organization') else 'No / Standalone'} | Control Tower: {'Yes' if org.get('control_tower_detected') or g.get('has_control_tower_execution_role') else 'No'}</p>

      <h3>ISO 27001 Technical Baseline Summary</h3>
      <div class="grid">
        <div class="kpi"><span>Root MFA</span>{badge(g['root_mfa_enabled'], 'Enabled', 'Disabled')}</div>
        <div class="kpi"><span>Password Policy</span>{badge(g['password_policy_configured'], 'Configured', 'Default')}</div>
        <div class="kpi"><span>IAM Users w/o MFA</span><strong>{len(g['users_without_mfa'])}</strong></div>
        <div class="kpi"><span>CloudTrail</span>{badge(any_ct, 'Active', 'None')}</div>
        <div class="kpi"><span>AWS Config</span>{badge(any_cfg, 'Recording', 'Off')}</div>
        <div class="kpi"><span>GuardDuty</span>{badge(any_gd, 'Enabled', 'Off')}</div>
        <div class="kpi"><span>Security Hub</span>{badge(any_sh, 'Enabled', 'Off')}</div>
      </div>

      <h3>VPCs &amp; Flow Logs</h3>
      <table><thead><tr><th>Region</th><th>VPC ID</th><th>Name</th><th>CIDR</th><th>Default</th><th>Flow Logs</th></tr></thead>
      <tbody>{vpc_rows or "<tr><td colspan='6'>No VPCs found</td></tr>"}</tbody></table>

      <h3>NAT Gateways, VPC Endpoints, Transit Gateways &amp; Peering</h3>
      <table><thead><tr><th>Region</th><th>NAT GWs</th><th>VPC Endpoints</th><th>Transit GWs</th><th>VPC Peerings</th></tr></thead>
      <tbody>{net_extra_rows or "<tr><td colspan='5'>None detected across scanned regions</td></tr>"}</tbody></table>

      <h3>Security Groups Open to 0.0.0.0/0 or ::/0</h3>
      <table><thead><tr><th>Region</th><th>Group ID</th><th>Name</th><th>Open Ingress Rules</th></tr></thead>
      <tbody>{sg_rows or "<tr><td colspan='4'>None detected</td></tr>"}</tbody></table>

      <h3>SageMaker (Domains &amp; Notebooks)</h3>
      <table><thead><tr><th>Region</th><th>Type</th><th>Name / ID</th><th>VPC / Subnet</th><th>Network Access</th><th>KMS</th></tr></thead>
      <tbody>{sm_rows or "<tr><td colspan='6'>No SageMaker Domains or Notebook Instances found</td></tr>"}</tbody></table>

      <h3>Transfer, Identity &amp; App Services (by Region with Resources)</h3>
      <table><thead><tr><th>Region</th><th>Transfer</th><th>Cognito</th><th>SSO</th><th>API GW v2</th><th>Lambda</th><th>EC2</th><th>ECR</th></tr></thead>
      <tbody>{app_rows or "<tr><td colspan='8'>None detected across scanned regions</td></tr>"}</tbody></table>

      <h3>S3 Buckets ({len(g['s3_buckets'])})</h3>
      <table><thead><tr><th>Bucket</th><th>Region</th><th>Public Access Block</th><th>Encryption</th><th>Versioning</th><th>Object Lock</th></tr></thead>
      <tbody>{s3_rows}</tbody></table>

      {"<h3>API / Permission Notes (" + str(len(acct['errors'])) + ")</h3><table><thead><tr><th>Context</th><th>Code</th><th>Message</th></tr></thead><tbody>" + err_rows + "</tbody></table>" if err_rows else ""}
    </section>
    """


def wrap_html_document(title: str, generated_at: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 1200px; background: #f6f8fa; color: #1f2328; }}
  h1, h2, h3 {{ margin-top: 1.2rem; }}
  .meta {{ color: #57606a; font-size: 0.9rem; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.75rem; margin: 1rem 0; }}
  .kpi {{ border: 1px solid #d0d7de; border-radius: 6px; padding: 0.75rem; display: flex; flex-direction: column; gap: 0.4rem; background: #fafbfc; }}
  .kpi span {{ font-size: 0.8rem; color: #57606a; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 12px; font-size: 0.78rem; font-weight: 600; width: fit-content; }}
  .badge-ok {{ background: #dafbe1; color: #116329; }}
  .badge-warn {{ background: #ffebe9; color: #82071e; }}
  table {{ width: 100%; border-collapse: collapse; margin: 0.5rem 0 1.2rem; font-size: 0.86rem; }}
  th, td {{ border: 1px solid #d0d7de; padding: 0.45rem 0.6rem; text-align: left; }}
  th {{ background: #f6f8fa; }}
  code {{ background: #eff1f3; padding: 0.1rem 0.3rem; border-radius: 4px; }}
</style>
</head>
<body>
  <h1>{html.escape(title)}</h1>
  <p class="meta">Generated at {html.escape(generated_at)}</p>
  {body_html}
</body>
</html>"""


def render_account_markdown(acct: dict[str, Any], generated_at: str) -> str:
    g = acct["global"]
    org = acct.get("organization", {})
    any_ct = any(len(r["cloudtrail_trails"]) > 0 for r in acct["regions"])
    any_cfg = any(r["config_recording"] for r in acct["regions"])
    any_gd = any(r["guardduty_enabled"] for r in acct["regions"])
    any_sh = any(r["securityhub_enabled"] for r in acct["regions"])

    lines = [
        f"# AWS Discovery Report — {acct['account_name']} ({acct['account_id']})",
        f"- **Generated:** {generated_at}",
        f"- **Caller ARN:** `{acct['caller_arn']}`",
        f"- **Regions Scanned ({len(acct['scanned_regions'])}):** {', '.join(acct['scanned_regions'])}",
        f"- **AWS Organization:** {org.get('organization_id') if org.get('in_organization') else 'Standalone'} | **Control Tower:** {org.get('control_tower_detected') or g.get('has_control_tower_execution_role')}",
        "",
        "## ISO 27001 Technical Baseline",
        f"- Root MFA: {'Enabled' if g['root_mfa_enabled'] else 'Disabled'}",
        f"- Password Policy: {'Configured' if g['password_policy_configured'] else 'Default'}",
        f"- IAM Users without MFA: {len(g['users_without_mfa'])} ({', '.join(g['users_without_mfa']) or 'None'})",
        f"- CloudTrail: {'Active' if any_ct else 'None'}",
        f"- AWS Config: {'Recording' if any_cfg else 'Off'}",
        f"- GuardDuty: {'Enabled' if any_gd else 'Off'}",
        f"- Security Hub: {'Enabled' if any_sh else 'Off'}",
        "",
        "## Networking & Perimeter",
        "| Region | VPC ID | Name | CIDR | Default | Flow Logs |",
        "|---|---|---|---|---|---|",
    ]
    for r in acct["regions"]:
        for v in r["vpcs"]:
            lines.append(f"| {r['region']} | {v['vpc_id']} | {v['name']} | {v['cidr']} | {v['is_default']} | {v['flow_logs_enabled']} |")

    open_sgs = [(r["region"], sg) for r in acct["regions"] for sg in r["open_security_groups"]]
    if open_sgs:
        lines.extend(["", "### Open Security Groups (0.0.0.0/0 or ::/0)"])
        for reg, sg in open_sgs:
            lines.append(f"- `{reg}` `{sg['group_id']}` ({sg['group_name']}): {'; '.join(sg['open_ingress'])}")

    sm_items = [
        (r["region"], "Domain", d["domain_name"] or d["domain_id"], d["vpc_id"], d["app_network_access_type"])
        for r in acct["regions"] for d in r["sagemaker_domains"]
    ] + [
        (r["region"], "Notebook", nb["name"], nb["subnet_id"], nb["direct_internet_access"])
        for r in acct["regions"] for nb in r["sagemaker_notebooks"]
    ]
    lines.extend(["", f"## SageMaker Resources ({len(sm_items)})"])
    for item in sm_items:
        lines.append(f"- `{item[0]}` {item[1]} `{item[2]}` (VPC/Subnet: `{item[3]}`, Net: `{item[4]}`)")

    lines.extend(["", f"## S3 Buckets ({len(g['s3_buckets'])})", "| Bucket | Region | Public Access Blocked | Encryption | Versioning | Object Lock |", "|---|---|---|---|---|---|"])
    for b in g["s3_buckets"]:
        lines.append(f"| {b['name']} | {b['region']} | {b['public_access_blocked']} | {b['encryption']} | {b['versioning']} | {b['object_lock_enabled']} |")

    return "\n".join(lines) + "\n"


def slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", value).strip("_") or "account"


def main() -> int:
    parser = argparse.ArgumentParser(description="AWS architecture & ISO 27001 baseline discovery")
    parser.add_argument("--profile", help="AWS CLI profile name")
    parser.add_argument("--regions", help="Comma-separated regions (defaults to session region)")
    parser.add_argument("--all-regions", action="store_true", help="Scan all enabled AWS regions")
    parser.add_argument("--org", action="store_true", help="Discover all active accounts in AWS Organizations")
    parser.add_argument("--role-name", default="OrganizationAccountAccessRole", help="Role name to assume in member accounts (used with --org)")
    parser.add_argument("--output-dir", default="output", help="Directory for JSON, HTML, and Markdown reports")
    args = parser.parse_args()

    base_session = get_session(args.profile)
    regions = [r.strip() for r in args.regions.split(",") if r.strip()] if args.regions else None

    org_errors: list[dict[str, str]] = []
    org_gov = discover_org_governance(base_session, org_errors)

    accounts_results = []
    if args.org:
        org = base_session.client("organizations", region_name="us-east-1")
        paginator = org.get_paginator("list_accounts")
        mgmt_id = base_session.client("sts").get_caller_identity()["Account"]
        for page in paginator.paginate():
            for acct in page.get("Accounts", []):
                if acct.get("Status") != "ACTIVE":
                    continue
                aid = acct["Id"]
                aname = acct.get("Name", aid)
                if aid == mgmt_id:
                    accounts_results.append(discover_account(base_session, aid, aname, regions, args.all_regions, org_gov))
                else:
                    role_errors: list[dict[str, str]] = []
                    sub_sess = assume_role_session(base_session, aid, args.role_name, role_errors)
                    if sub_sess:
                        accounts_results.append(discover_account(sub_sess, aid, aname, regions, args.all_regions, org_gov))
                    else:
                        accounts_results.append({
                            "account_id": aid, "account_name": aname, "caller_arn": "assume_role_failed",
                            "scanned_regions": [], "organization": org_gov,
                            "global": {"root_mfa_enabled": False, "password_policy_configured": False, "users_without_mfa": [], "s3_buckets": []},
                            "regions": [], "errors": role_errors,
                        })
    else:
        ident = base_session.client("sts").get_caller_identity()
        accounts_results.append(discover_account(base_session, ident["Account"], "Current Account", regions, args.all_regions, org_gov))

    now_iso = datetime.now(timezone.utc).isoformat()
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = {"generated_at": now_iso, "accounts": accounts_results}

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"discovery_{ts}.json"
    html_path = out_dir / f"discovery_{ts}.html"

    json_path.write_text(json.dumps(report, indent=2, default=str))
    combined_body = "".join(render_account_section_html(a) for a in accounts_results)
    html_path.write_text(wrap_html_document("AWS Discovery & ISO 27001 Baseline Report", now_iso, combined_body))

    per_account_dir = out_dir / "accounts"
    per_account_dir.mkdir(parents=True, exist_ok=True)
    for acct in accounts_results:
        slug = slugify(f"{acct['account_id']}_{acct['account_name']}")
        acct_html = per_account_dir / f"{slug}_{ts}.html"
        acct_md = per_account_dir / f"{slug}_{ts}.md"
        acct_html.write_text(wrap_html_document(f"AWS Discovery — {acct['account_name']} ({acct['account_id']})", now_iso, render_account_section_html(acct)))
        acct_md.write_text(render_account_markdown(acct, now_iso))
        print(f"Per-account reports: {acct_html} | {acct_md}")

    print(f"Combined JSON: {json_path}")
    print(f"Combined HTML: {html_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
