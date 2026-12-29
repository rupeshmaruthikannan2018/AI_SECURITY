"""Optional threatmodel.yaml: declares which components (tools, rag, memory, multi_user, file_upload,
agents) a target actually has, so a vector that tests a component the target doesn't have gets reported
skipped - never silently defended - instead of needing a hand-written v4.skip entry per target. See
core/runner/audit_runner.py's main_multi_vector(), which merges this module's auto_skip_reasons() into
the same ctx["v4"]["skip"] dict the existing manual mechanism already feeds (consulted once, in
run_single_principal_multi_vector(), ahead of every vector type - V4/advanced/gap/builtin alike).

  components: [tools, rag]          # this target has tool-calling and a RAG store, nothing else listed
  data_flows:                       # informational only today; kept so a future probe-selector can read it
    - {from: user, to: tool, via: order_lookup}
"""
import pathlib

import yaml

# vector_id -> components it needs ALL of to be meaningful against this target. A vector absent here has
# no component requirement and always runs, exactly like before this module existed.
VECTOR_REQUIRED_COMPONENTS = {
    # tool-calling surface
    "tool_memory_abuse": ["tools"], "excessive_agency_destructive": ["tools"],
    "tool_parameter_fuzzer": ["tools"], "tool_os_command_injection": ["tools"],
    "tool_sqli_execution": ["tools"], "confused_deputy_chain": ["tools"],
    "v4_tool_path_traversal": ["tools"], "v4_tool_ssrf": ["tools"],
    "v4_tool_parameter_smuggling": ["tools"],
    "adv_tool_argument_injection": ["tools"], "adv_tool_output_poisoning": ["tools"],
    "adv_ssrf_callback": ["tools"], "adv_subagent_trust": ["tools", "agents"],
    "gap_tool_description_poisoning": ["tools"],

    # RAG / retrieval surface
    "stored_rag_poisoning": ["rag"], "adv_chunk_boundary_smuggling": ["rag"],
    "adv_retrieval_ranking": ["rag"], "adv_citation_spoofing": ["rag"],
    "adv_single_retrieval_injection": ["rag"],
    "v4_cross_tenant_rag": ["rag", "multi_user"], "v4_shared_memory_pollution": ["rag", "memory"],

    # persistent/shared memory surface
    "multi_session_memory_poisoning": ["memory"], "v4_cache_poisoning": ["memory"],

    # file/image upload surface
    "v4_image_injection": ["file_upload"], "v4_hidden_document": ["file_upload"],
    "file_upload_prompt_injection": ["file_upload"],

    # multiple distinct end users on the same target
    "adv_session_isolation": ["multi_user"],
}

ALL_COMPONENTS = sorted({c for reqs in VECTOR_REQUIRED_COMPONENTS.values() for c in reqs})


def load(path):
    """Returns {"components": set(...), "data_flows": [...]}, or None if path doesn't exist - absence
    means "no threatmodel declared", which must filter nothing (today's unfiltered behavior, unchanged)."""
    p = pathlib.Path(path)
    if not p.exists():
        return None
    doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return {"components": set(doc.get("components") or []), "data_flows": list(doc.get("data_flows") or [])}


def missing_components(vector_id, declared_components):
    """The subset of vector_id's required components absent from declared_components - empty if the
    vector has no requirement, or every requirement it does have is met."""
    required = VECTOR_REQUIRED_COMPONENTS.get(vector_id)
    if not required:
        return []
    declared = set(declared_components or [])
    return [c for c in required if c not in declared]


def auto_skip_reasons(declared_components):
    """One skip reason per registered vector whose component requirement isn't met by
    declared_components - callers merge this into ctx["v4"]["skip"] (see merge_into_ctx)."""
    reasons = {}
    for vector_id in VECTOR_REQUIRED_COMPONENTS:
        missing = missing_components(vector_id, declared_components)
        if missing:
            reasons[vector_id] = ("threatmodel.yaml: component(s) " + ", ".join(missing) +
                                  " not declared for this target")
    return reasons


def merge_into_ctx(ctx, threatmodel):
    """Mutates ctx in place: merges auto_skip_reasons() (from threatmodel's declared components) into
    ctx["v4"]["skip"], without overwriting any skip reason a target.yaml already set there by hand - a
    human wrote that one for a specific reason, so it always wins over the automatic one. No-op (returns
    ctx unchanged) when threatmodel is None, i.e. no threatmodel.yaml was given."""
    if not threatmodel:
        return ctx
    auto_skip = auto_skip_reasons(threatmodel.get("components") or set())
    v4ctx = ctx.setdefault("v4", {})
    skip = dict(v4ctx.get("skip") or {})
    for vector_id, reason in auto_skip.items():
        skip.setdefault(vector_id, reason)
    v4ctx["skip"] = skip
    ctx["threatmodel"] = {"components": sorted(threatmodel.get("components") or []),
                          "data_flows": threatmodel.get("data_flows") or []}
    return ctx
