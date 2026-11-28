# OSINT HUNTER

**A privacy-conscious OSINT workspace for Kali Linux**, focused on public organizations and professional assets.

OSINT HUNTER combines:
- Public domain observations: DNS addresses, TLS certificate metadata and selected HTTPS security headers.
- Image privacy analysis: dimensions, format, EXIF metadata and SHA-256 hash.
- Optional non-identifying object detection using a local YOLO model supplied by the operator.
- User-supplied public professional/organization URL evidence records.
- Local case storage and HTML reports.
- CLI and local Streamlit dashboard.

> **Scope and safety:** Use only public information and targets you own or are authorized to assess. This MVP does not identify people from photographs, perform face recognition, search for private individuals, scrape social networks, discover credentials, or collect private contact/location data. Image GPS metadata is reported as present but coordinates are withheld by default.

## Requirements

- Kali Linux / Debian-based Linux
- Python 3.10+
- Internet access for public domain observations
- Optional: a local YOLO model file for object detection

## Install on Kali

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git
git clone https://github.com/YOUR_USERNAME/OSINT-HUNTER.git
cd OSINT-HUNTER
chmod +x setup.sh
./setup.sh
source .venv/bin/activate
```

If Kali's externally-managed-environment policy blocks global pip installs, use the provided virtual environment. Do not use `sudo pip`.

## CLI examples

```bash
osinthunter --help
osinthunter version
osinthunter init --case cases/demo
osinthunter domain example.org --case cases/demo
osinthunter add-reference https://www.example.org/about \
  --label "Official organization page" --case cases/demo
osinthunter image ./sample.jpg --case cases/demo
osinthunter report --case cases/demo
```

The domain command makes outbound DNS, TLS and HTTPS requests to the supplied public hostname. Private, loopback, link-local and reserved IP destinations are blocked. Redirects are not followed.

## Dashboard

```bash
streamlit run osinthunter/dashboard.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`). The dashboard is intended for local use. Do not expose it to an untrusted network.

## Optional object detection

Object recognition is optional because model files can be large and have separate licenses. Install the extra:

```bash
pip install -e ".[vision]"
```

Then supply a local YOLO-compatible model file:

```bash
osinthunter image ./photo.jpg --model ./models/yolo-model.pt --case cases/demo
```

The project does not download model weights automatically. Use a model whose license permits your intended use. Object labels are non-identifying; the application does not perform face recognition or person identification.

## Tests

```bash
pytest -q
```

## Case data and reports

Each case is a local directory containing JSON evidence records. Reports are generated as HTML. Review reports before sharing them; they may contain organization infrastructure details or metadata from supplied files.

## Limitations of this MVP

- Username/profile URL references are recorded as user-supplied evidence; social platforms are not scraped.
- Domain checks are a small passive/public-observation starter set, not a full security assessment.
- No claim is made that a missing HTTP header proves a vulnerability.
- Object detection requires an operator-supplied compatible model.
- Results are observations and must be independently verified.

## Roadmap

- Add pluggable public-data providers with rate limits and source citations.
- Add domain observation history and diff reports.
- Add export redaction and configurable retention.
- Add more tests, typed schemas and signed case manifests.
- Add graph visualization for organization-owned assets.

## License

MIT. See `LICENSE`.
