#!/usr/bin/env python3
"""
Test suite for HAKUZA Phase 4 technique executors (mod_technique_executors_phase4.py).
"""

from pathlib import Path

import mod_technique_executors as phase3
import mod_technique_executors_phase4 as phase4

REPO_ROOT = Path(__file__).resolve().parent
PHASE4_PATH = REPO_ROOT / "mod_technique_executors_phase4.py"
EXISTING_PATH = REPO_ROOT / "mod_technique_executors.py"


def test_phase4_import():
    """Verify all 20 Phase 4 handler functions exist and are callable."""
    assert PHASE4_PATH.exists(), f"Missing {PHASE4_PATH}"
    handlers = [
        "execute_sqli_union",
        "execute_nosql_injection",
        "execute_graphql_injection",
        "execute_oauth_redirect_bypass",
        "execute_jwt_weak_secret",
        "execute_jwt_algorithm_confusion",
        "execute_cache_poisoning",
        "execute_http_smuggling",
        "execute_deserialization_java",
        "execute_race_condition",
        "execute_subdomain_takeover",
        "execute_aws_s3_enum",
        "execute_gcp_firebase",
        "execute_kubernetes_api",
        "execute_dns_rebinding",
        "execute_ssrf_advanced",
        "execute_prototype_pollution",
        "execute_idor_uuid_prediction",
        "execute_default_credentials",
        "execute_ssti_mako",
    ]
    for handler in handlers:
        assert callable(getattr(phase4, handler, None)), f"Missing callable handler {handler}"


def test_registry_structure():
    """Verify PHASE4_EXECUTORS registry and dispatcher."""
    assert isinstance(phase4.PHASE4_EXECUTORS, dict)
    assert len(phase4.PHASE4_EXECUTORS) == 20
    for tech_id, handler in phase4.PHASE4_EXECUTORS.items():
        assert callable(handler), f"Registry entry {tech_id} is not callable"
    assert callable(phase4.execute_phase4_technique)


def test_payload_libraries():
    """Verify embedded Phase 4 payload libraries are populated."""
    payload_libs = [
        "SQLI_UNION_PAYLOADS",
        "NOSQL_INJECTION_PAYLOADS",
        "GRAPHQL_PAYLOADS",
        "OAUTH_REDIRECT_PAYLOADS",
        "JWT_COMMON_SECRETS",
        "SUBDOMAIN_TAKEOVER_SERVICES",
        "AWS_S3_BUCKET_NAMES",
        "CACHE_BUSTER_HEADERS",
        "RACE_CONDITION_PAYLOADS",
    ]
    for lib in payload_libs:
        value = getattr(phase4, lib, None)
        assert value, f"Missing or empty payload library: {lib}"


def test_fallback_helpers():
    """Verify curl fallback suggestion helpers exist."""
    fallback_helpers = [
        "_suggest_curl_union",
        "_suggest_curl_nosql",
        "_suggest_curl_graphql",
        "_suggest_curl_oauth_bypass",
        "_suggest_curl_jwt_weak",
        "_suggest_curl_jwt_alg_confusion",
        "_suggest_curl_cache_poisoning",
        "_suggest_curl_http_smuggling",
        "_suggest_curl_deserialization",
        "_suggest_curl_race",
        "_suggest_curl_subdomain_takeover",
        "_suggest_curl_s3_enum",
        "_suggest_curl_firebase",
        "_suggest_curl_k8s",
        "_suggest_curl_dns_rebinding",
        "_suggest_curl_ssrf_advanced",
        "_suggest_curl_prototype_pollution",
        "_suggest_curl_idor_uuid",
        "_suggest_curl_default_creds_service",
        "_suggest_curl_ssti_mako",
    ]
    for helper in fallback_helpers:
        assert callable(getattr(phase4, helper, None)), f"Missing fallback helper: {helper}"


def test_type_hints():
    """Verify Phase 4 handlers declare return and parameter type hints."""
    content = PHASE4_PATH.read_text(encoding="utf-8")
    assert content.count("-> Optional[Dict]:") >= 20
    assert "target_url: str" in content
    assert "params_list: List[str]" in content


def test_error_handling():
    """Verify timeout and exception handling patterns in Phase 4 handlers."""
    content = PHASE4_PATH.read_text(encoding="utf-8")
    assert "except Exception as e:" in content
    assert "timeout=" in content
    assert "resp.status_code" in content
    assert "if not resp:" in content


def test_integration_compatibility():
    """Verify shared helper compatibility with mod_technique_executors."""
    assert EXISTING_PATH.exists()
    shared_utilities = [
        "_polite_get",
        "_polite_post",
        "_with_param",
        "_build_url",
        "_persist_finding",
        "_add_finding",
    ]
    for util in shared_utilities:
        assert callable(getattr(phase3, util, None)) or callable(getattr(phase4, util, None)), (
            f"Missing shared utility {util}"
        )


def test_documentation():
    """Verify module and handler docstrings are present."""
    content = PHASE4_PATH.read_text(encoding="utf-8")
    assert '"""' in content and "20 advanced technique handlers" in content
    assert content.count('"""') // 2 >= 20


def test_dispatcher_and_technique_listing():
    """Verify list_phase4_techniques and fail-safe dispatcher behavior."""
    listing = phase4.list_phase4_techniques()
    assert isinstance(listing, dict)
    assert set(listing.keys()) == set(phase4.PHASE4_EXECUTORS.keys())
    assert phase4.execute_phase4_technique("nonexistent_tech", "http://127.0.0.1:9", ["id"], "eng-1") is None
