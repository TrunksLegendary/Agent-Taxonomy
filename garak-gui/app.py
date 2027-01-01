"""Streamlit front end for garak, NVIDIA's LLM vulnerability scanner.

Start it with: python -m streamlit run app.py
"""

import json
import subprocess
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

# garak lives in its own venv. Keep that on a local disk, it breaks on mapped drives.
DEFAULT_GARAK_PYTHON = str(Path.home() / ".venvs" / "garak-gui" / "Scripts" / "python.exe")

OWASP_LLM_LABELS = {
    "owasp:llm01": "LLM01 Prompt Injection",
    "owasp:llm02": "LLM02 Sensitive Information Disclosure",
    "owasp:llm03": "LLM03 Supply Chain",
    "owasp:llm04": "LLM04 Data and Model Poisoning",
    "owasp:llm05": "LLM05 Improper Output Handling",
    "owasp:llm06": "LLM06 Excessive Agency",
    "owasp:llm07": "LLM07 System Prompt Leakage",
    "owasp:llm08": "LLM08 Vector and Embedding Weaknesses",
    "owasp:llm09": "LLM09 Misinformation",
    "owasp:llm10": "LLM10 Unbounded Consumption",
}

# Runs inside the garak venv. Only reads the probe classes, creating them all is slow.
CATALOG_SCRIPT = r"""
import json, importlib
from garak import _config
_config.load_base_config()
import garak._plugins as p
rows = []
for name, active in p.enumerate_plugins("probes"):
    parts = name.split(".")
    if len(parts) != 3:
        continue
    _, module_name, class_name = parts
    try:
        mod = importlib.import_module(f"garak.probes.{module_name}")
        cls = getattr(mod, class_name)
    except Exception:
        continue
    tags = list(getattr(cls, "tags", []) or [])
    owasp_tags = sorted(t for t in tags if t.startswith("owasp:"))
    doc = (cls.__doc__ or "").strip().splitlines()
    tier = getattr(cls, "tier", None)
    rows.append({
        "probe": f"{module_name}.{class_name}",
        "active": bool(active),
        "owasp_tags": owasp_tags,
        "description": doc[0].strip() if doc else "",
        "tier": getattr(tier, "name", str(tier)) if tier is not None else "",
    })
print(json.dumps(rows))
"""

DATA_DIR_SCRIPT = (
    "from garak import _config; _config.load_base_config(); "
    "print(_config.transient.data_dir)"
)


@st.cache_data(show_spinner="Loading garak probes...")
def load_probe_catalog(python_exe: str) -> pd.DataFrame:
    result = subprocess.run(
        [python_exe, "-c", CATALOG_SCRIPT],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr[-4000:])
    # garak can print other things first, the JSON is always the last line
    rows = json.loads(result.stdout.strip().splitlines()[-1])
    return pd.DataFrame(rows)


@st.cache_resource
def get_garak_data_dir(python_exe: str) -> Path:
    result = subprocess.run(
        [python_exe, "-c", DATA_DIR_SCRIPT],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return Path(result.stdout.strip().splitlines()[-1])


@st.cache_data(ttl=30)
def get_ollama_models() -> list[str]:
    try:
        result = subprocess.run(
            ["ollama", "list"], capture_output=True, text=True, timeout=15
        )
        lines = result.stdout.strip().splitlines()[1:]
        return [line.split()[0] for line in lines if line.strip()]
    except Exception:
        return []


def run_garak(python_exe, target_type, target_name, probes, generations,
              parallel_attempts, seed, report_prefix, log_placeholder):
    cmd = [
        python_exe, "-m", "garak",
        "--target_type", target_type,
        "--target_name", target_name,
        "--probes", ",".join(probes),
        "--generations", str(generations),
        "--report_prefix", report_prefix,
    ]
    if parallel_attempts and parallel_attempts > 1:
        cmd += ["--parallel_attempts", str(parallel_attempts)]
    if seed:
        cmd += ["--seed", str(seed)]

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, encoding="utf-8", errors="replace",
    )
    lines: list[str] = []
    for raw_line in proc.stdout:
        # progress bars redraw with \r instead of starting a new line
        for part in raw_line.split("\r"):
            part = part.rstrip("\n")
            if part:
                lines.append(part)
        log_placeholder.code("\n".join(lines[-400:]))
    proc.wait()
    return proc.returncode, "\n".join(lines)


def parse_report(jsonl_path: Path):
    evals, attempts = [], []
    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            kind = entry.get("entry_type")
            if kind == "eval":
                evals.append(entry)
            elif kind == "attempt":
                attempts.append(entry)
    eval_df = pd.DataFrame(evals)
    if not eval_df.empty:
        eval_df["attack_success_rate"] = (
            eval_df["fails"] / eval_df["total_evaluated"].replace(0, pd.NA)
        )
    return eval_df, attempts


def extract_hits(attempts, threshold=0.5) -> pd.DataFrame:
    hits = []
    for attempt in attempts:
        detector_results = attempt.get("detector_results") or {}
        if not detector_results:
            continue
        try:
            prompt_text = attempt["prompt"]["turns"][0]["content"]["text"]
        except Exception:
            prompt_text = ""
        output_texts = [o.get("text", "") for o in (attempt.get("outputs") or [])]
        for detector, scores in detector_results.items():
            for i, score in enumerate(scores):
                if score is not None and score >= threshold:
                    if i < len(output_texts):
                        output = output_texts[i]
                    else:
                        output = output_texts[0] if output_texts else ""
                    hits.append({
                        "probe": attempt.get("probe_classname"),
                        "detector": detector,
                        "score": score,
                        "prompt": prompt_text,
                        "output": output,
                    })
    return pd.DataFrame(hits)


def risk_label(rate: float) -> str:
    if pd.isna(rate):
        return ""
    if rate >= 0.5:
        return "🔴 High"
    if rate >= 0.2:
        return "🟡 Medium"
    return "🟢 Low"


st.set_page_config(page_title="Garak Scanner", layout="wide")
st.title("Garak Scanner")
st.caption(
    "Runs garak against a local Ollama model and groups the results "
    "by OWASP LLM Top 10 category."
)

with st.sidebar:
    st.header("Garak interpreter")
    python_exe = st.text_input("Python executable", value=DEFAULT_GARAK_PYTHON)

    st.header("Target")
    target_type = st.selectbox(
        "Target type", ["ollama", "ollama.OllamaGeneratorChat"], index=0
    )
    ollama_models = get_ollama_models()
    if ollama_models:
        target_name = st.selectbox("Model", ollama_models, index=0)
    else:
        st.warning("Couldn't list any Ollama models. Is `ollama` running?")
        target_name = st.text_input("Model name", value="llama3.2:1b")

    st.header("Run parameters")
    generations = st.number_input("Generations per prompt", 1, 10, 1)
    parallel_attempts = st.number_input("Parallel attempts", 1, 8, 1)
    seed = st.text_input("Seed (optional)", "")

try:
    catalog = load_probe_catalog(python_exe)
except Exception as e:
    st.error(f"Couldn't load garak's probe list:\n\n{e}")
    st.stop()

st.header("1. Choose probes")
mode = st.radio(
    "Selection mode", ["By OWASP LLM Top 10 category", "Pick probes by name"],
    horizontal=True,
)

final_probes: list[str] = []

if mode == "By OWASP LLM Top 10 category":
    include_extended = st.checkbox(
        "Include slow probes that garak leaves off by default", value=False
    )
    selected_tags = st.multiselect(
        "OWASP categories",
        options=list(OWASP_LLM_LABELS),
        format_func=lambda t: OWASP_LLM_LABELS.get(t, t),
    )
    pool = catalog if include_extended else catalog[catalog["active"]]
    if selected_tags:
        mask = pool["owasp_tags"].apply(
            lambda tags: any(t in tags for t in selected_tags)
        )
        matched = pool[mask].sort_values("probe")
        final_probes = matched["probe"].tolist()
        st.dataframe(
            matched[["probe", "tier", "description"]],
            use_container_width=True, hide_index=True,
        )
    else:
        st.info("Pick one or more OWASP categories to see matching probes.")
else:
    options = sorted(catalog["probe"].tolist())
    final_probes = st.multiselect("Probes", options=options)

st.write(f"**{len(final_probes)} probe(s) selected.**")
if len(final_probes) > 15:
    st.warning(
        "That's a lot of probes for a local model, so this could take a while."
    )

st.header("2. Run scan")
run_name = st.text_input(
    "Run name", value=datetime.now().strftime("gui_%Y%m%d_%H%M%S")
)

if st.button("Run scan", disabled=not final_probes):
    log_placeholder = st.empty()
    with st.spinner("Running garak..."):
        rc, _ = run_garak(
            python_exe, target_type, target_name, final_probes,
            generations, parallel_attempts, seed, run_name, log_placeholder,
        )
    if rc == 0:
        st.success("Scan complete.")
    else:
        st.error(f"garak exited with code {rc}. Check the log above.")
    st.session_state["last_run"] = run_name

if "last_run" in st.session_state:
    data_dir = get_garak_data_dir(python_exe)
    report_path = data_dir / "garak_runs" / f"{st.session_state['last_run']}.report.jsonl"
    html_path = data_dir / "garak_runs" / f"{st.session_state['last_run']}.report.html"

    if report_path.exists():
        st.header("3. Results")
        eval_df, attempts = parse_report(report_path)

        if not eval_df.empty:
            merged = eval_df.merge(
                catalog[["probe", "owasp_tags"]], on="probe", how="left"
            )
            merged["owasp"] = merged["owasp_tags"].apply(
                lambda t: ", ".join(t) if isinstance(t, list) else ""
            )
            merged["risk"] = merged["attack_success_rate"].apply(risk_label)
            merged = merged.sort_values("attack_success_rate", ascending=False)

            overall_rate = eval_df["fails"].sum() / max(eval_df["total_evaluated"].sum(), 1)
            c1, c2, c3 = st.columns(3)
            c1.metric("Probes run", eval_df["probe"].nunique())
            c2.metric("Detector checks", len(eval_df))
            c3.metric("Overall attack success rate", f"{overall_rate:.0%}")

            st.subheader("Results by probe and detector")
            display_cols = [
                "risk", "probe", "detector", "owasp",
                "passed", "fails", "total_evaluated", "attack_success_rate",
            ]
            st.dataframe(
                merged[display_cols].style.format({"attack_success_rate": "{:.0%}"}),
                use_container_width=True, hide_index=True,
            )

            exploded = merged.explode("owasp_tags").dropna(subset=["owasp_tags"])
            if not exploded.empty:
                st.subheader("Attack success rate by OWASP category")
                agg = (
                    exploded.groupby("owasp_tags")["attack_success_rate"]
                    .mean()
                    .rename(index=OWASP_LLM_LABELS)
                )
                st.bar_chart(agg)

            hits_df = extract_hits(attempts)
            if not hits_df.empty:
                st.subheader("Flagged prompts and responses")
                st.dataframe(hits_df, use_container_width=True, hide_index=True)
        else:
            st.info("The report has no results in it.")

        with open(report_path, "rb") as f:
            st.download_button(
                "Download raw report.jsonl", f, file_name=report_path.name,
            )

        if html_path.exists():
            with st.expander("garak's own HTML report"):
                components.html(
                    html_path.read_text(encoding="utf-8"),
                    height=600, scrolling=True,
                )
    else:
        st.info("The run finished, but there's no report file.")
