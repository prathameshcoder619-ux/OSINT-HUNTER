from pathlib import Path
import json
import streamlit as st
from osinthunter.core import collect_domain, save_case, add_public_reference
from osinthunter.images import analyze_image
from osinthunter.reports import write_report

st.set_page_config(page_title="OSINT HUNTER", page_icon="🛰️", layout="wide")
st.title("🛰️ OSINT HUNTER")
st.caption("Local, privacy-conscious OSINT workspace for public organizations and professional assets.")
case = st.sidebar.text_input("Case directory", "case")
Path(case).mkdir(parents=True, exist_ok=True)
st.sidebar.info("Use only public sources and targets you are authorized to assess. No face recognition, private-person profiling or credential discovery.")
tab1, tab2, tab3, tab4 = st.tabs(["Domain audit", "Image analysis", "Public reference", "Case report"])
with tab1:
    st.subheader("Public organization domain audit")
    target = st.text_input("Public domain", placeholder="example.org")
    if st.button("Audit domain", type="primary"):
        try:
            with st.spinner("Collecting public DNS, TLS and HTTPS header observations..."):
                rec = collect_domain(target)
                saved = save_case(case, rec)
            st.success(f"Saved {saved}")
            st.json(rec)
        except Exception as e:
            st.error(str(e))
with tab2:
    st.subheader("Image metadata and optional object recognition")
    uploaded = st.file_uploader("Upload an image", type=["jpg","jpeg","png","webp","tif","tiff"])
    model_path = st.text_input("Optional local YOLO model path", help="No model is downloaded. Use a model you have rights to use.")
    if uploaded and st.button("Analyze image"):
        tmp = Path(case) / Path(uploaded.name).name
        tmp.write_bytes(uploaded.getvalue())
        try:
            rec = analyze_image(str(tmp), model_path or None)
            saved = save_case(case, rec)
            st.success(f"Saved {saved}")
            st.json(rec)
        except Exception as e:
            st.error(str(e))
        finally:
            try: tmp.unlink()
            except OSError: pass
with tab3:
    st.subheader("Save a public professional or organization reference")
    url = st.text_input("Public URL", placeholder="https://www.example.org/about")
    label = st.text_input("Label", placeholder="Official organization profile")
    if st.button("Save reference"):
        try:
            rec = add_public_reference(url, label)
            saved = save_case(case, rec)
            st.success(f"Saved {saved}")
            st.json(rec)
        except Exception as e:
            st.error(str(e))
with tab4:
    st.subheader("Evidence collected in this case")
    records = []
    for p in sorted(Path(case).glob("*.json")):
        try: records.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception: pass
    st.metric("Saved records", len(records))
    if records:
        st.dataframe([{"type":r.get("kind"), "target":r.get("target",r.get("filename",r.get("url",""))), "collected":r.get("collected_at")} for r in records], use_container_width=True)
        if st.button("Generate HTML report", type="primary"):
            try:
                out = write_report(case)
                st.success(f"Report created: {out}")
                st.download_button("Download report", out.read_bytes(), file_name="osint_hunter_report.html", mime="text/html")
            except Exception as e: st.error(str(e))
