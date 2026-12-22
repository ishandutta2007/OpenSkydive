<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/openskydive-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/openskydive-logo-light.png">
    <img src="assets/openskydive-logo-light.png" alt="OpenSkydive — Open-Weight, Model-Agnostic Computer-Use AI Agent Logo" width="380">
  </picture>
</p>

<h1 align="center">🪂 OpenSkydive — The Open-Weight, Model-Agnostic Desktop &amp; Voice AI Agent</h1>

<p align="center">
  <strong>Break free from single-vendor AI silos. Control your Mac, Windows, or Linux desktop using open-weight models (Ollama, vLLM, LM Studio, Qwen, Llama, DeepSeek, Nemotron) or any AI provider—with zero OpenAI lock-in.</strong>
</p>

<p align="center">
  <a href="https://github.com/ishandutta2007/OpenSkydive/actions/workflows/ci.yml"><img src="https://github.com/ishandutta2007/OpenSkydive/actions/workflows/ci.yml/badge.svg" alt="OpenSkydive CI Status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Open--Weight%20First-Ollama%20%7C%20vLLM%20%7C%20LM%20Studio-0EA5E9?style=flat-square" alt="Open-Weight First">
  <img src="https://img.shields.io/badge/macOS-14%2B%20(Apple%20Silicon)-111827?style=flat-square&logo=apple" alt="macOS 14+">
  <img src="https://img.shields.io/badge/Windows-Preview%20(x64)-0078D4?style=flat-square" alt="Windows Preview">
  <img src="https://img.shields.io/badge/Linux-Preview%20(x86__64)-555555?style=flat-square&logo=linux" alt="Linux Preview">
</p>

<p align="center">
  <a href="#-the-openskydive-manifesto-why-decouple-from-openai">🧭 Ideology</a> •
  <a href="#-open-weight--local-first-stack">🧠 Open-Weight Stack</a> •
  <a href="#-quick-start--installation">⚡ Quick Start</a> •
  <a href="#%EF%B8%8F-architecture--how-it-works">⚙️ Architecture</a> •
  <a href="#-openskydive-vs-proprietary-agents">📊 Comparison</a> •
  <a href="#-mcp-server-integration">🔌 MCP Server</a> •
  <a href="#%EF%B8%8F-safety--privacy-guarantees">🛡️ Safety</a>
</p>

<p align="center">
  <img src="assets/openskydive-hero-banner.png" alt="OpenSkydive Open-Weight Desktop and Voice AI Agent connecting screen and audio streams to Ollama, vLLM, Qwen, Llama, OpenRouter, Gemini, and Claude" width="900">
</p>

---

## 🧭 The OpenSkydive Manifesto: Why Decouple From OpenAI?

Proprietary desktop operators lock your screen, voice, and workflows inside a single closed cloud ecosystem—charging **$100+/month** subscriptions, restricting which model can see your display, and forcing every keystroke through vendor-controlled endpoints.

**OpenSkydive exists on a fundamentally different premise: your computer-use agent belongs to you, not an AI lab.** 🔓

| Principle | 🔒 Closed Single-Vendor Agents | 🪂 OpenSkydive Philosophy |
| :--- | :--- | :--- |
| **Model Sovereignty** | Locked to one proprietary model family | **100% Decoupled:** Swap planners, deciders, pointer models, and STT independently |
| **Open-Weight Readiness** | Cloud-only or treated as an afterthought | **First-Class Local Stack:** Ollama, vLLM, LM Studio, SGLang, `whisper.cpp`, ONNX, Dexter-1 |
| **Zero Vendor SDK Bloat** | Heavy proprietary SDK dependencies | **Thin `httpx` Adapters:** Clean, inspectable HTTP/WebSocket clients with zero vendor lock-in |
| **Local Safety Enforcement** | Opaque server-side guardrails | **Deterministic Local Gate:** Safety rules enforced on your own hardware in Python &amp; Rust |
| **Privacy by Architecture** | Mandatory cloud streaming | **100% Air-Gapped Option:** Run screen vision, risk checks, and voice entirely on localhost |

> 💡 **Run every layer locally—or mix and match freely.** Pair a **Qwen-VL** or **Llama Vision** planner on Ollama with a **Nemotron 8B** decider on vLLM, **Parakeet v3** offline speech-to-text, and **Dexter-1 0.8B** for pixel pointing. Zero API keys. Zero bytes leaving your machine.

<p align="center">
  <img src="assets/openskydive-decoupled-banner.png" alt="OpenSkydive Architecture showing complete decoupling from proprietary OpenAI APIs, routing screen and voice streams to local open-weight models or any cloud provider" width="900">
</p>

---

## 🧠 Open-Weight &amp; Local-First AI Stack

Most "model-agnostic" wrappers quietly fall back to OpenAI for speech transcription, safety decisions, or structured outputs. **OpenSkydive decouples every single pipeline stage** so you can run pure open-weight weights end-to-end—or swap in OpenRouter, Anthropic Claude, Google Gemini, DeepSeek, or any OpenAI-compatible gateway.

### 1. 👁️ Vision &amp; Action Planners (`--provider`)
| Backend | Provider Spec | Best For |
| :--- | :--- | :--- |
| 🦙 **Ollama (Local)** | `ollama:<model>` (e.g. `ollama:qwen3-vl:4b-instruct`) | Zero-key local open-weight vision-language models (`qwen3-vl`, `qwen2.5vl`, `qwen3.5`, `llama3.2-vision`, `llava`, `minicpm-v`, `gemma3`, `mistral-small3`, `moondream`) |
| ⚡ **vLLM / SGLang** | `vllm:<model>` | High-throughput GPU serving of open-weight multimodal models |
| 🖥️ **LM Studio** | `lmstudio:<model>` | One-click local GUI model hosting on macOS, Windows &amp; Linux |
| 🔗 **Any OpenAI-Compatible Server** | `openai-compatible:<model>` | Self-hosted clusters, LiteLLM, LocalAI, TGI, or custom gateways |
| 🌐 **OpenRouter** | `openrouter:<model-id>` | Unified access to open-weight &amp; frontier models (`anthropic/claude-haiku-5.5`, Qwen, Llama, DeepSeek) |
| 🐋 **DeepSeek** | `deepseek:<model>` | Fast DeepSeek Chat Completions + native `deepseek:asr` fallback |
| ✨ **Google Gemini &amp; Live** | `gemini:<model>`, `gemini-live:<model>`, `gemini-computer-use:<model>` | Native multimodal streaming &amp; full-duplex live voice |
| 🧠 **Anthropic Claude** | `anthropic:<model>` | Direct Anthropic Messages API streaming |
| 🧩 **Optional OpenAI / Codex** | `openai:<model>`, `openai-realtime:<model>`, `chatgpt:` | Completely optional—never required |
| 🧪 **Offline Demo** | `fake:demo` | Scripted offline dry runs with zero model, zero key, and zero network |

### 2. ⚖️ Decoupled Decision &amp; Safety Layer (`--decider`)
OpenSkydive splits quick yes/no judgments (*"Is this speech addressed to me?"*, *"Is the task done?"*, *"Is this click risky?"*) from the main planner so slow vision models aren't wasted on simple classification:

- 🟢 **`local` / `heuristic`** — Purely offline deterministic rules. Zero network, zero keys, instant response.
- 🔥 **`nemotron[:<model>]`** — Run **NVIDIA Nemotron 3.5 Decision 8B** on your own vLLM or SGLang server (`OPENSKYDIVE_NEMOTRON_BASE_URL`, default `http://127.0.0.1:8000/v1`). No API key, no screenshots sent.
- 🧩 **`structured:<provider>`** — Use *any* planner backend (including `structured:ollama:...` or `structured:openrouter:...`) via JSON structured output.
- ⚡ **`jev` / `jev:openrouter:typesafe/jev-1.14`** — Dedicated fast decision model via TypeSafe or OpenRouter.
- 💎 **`gemini-decision[:<model>]`** — Google Gemini Decisions API.
- 🔌 **`openai:gpt-6-luna`** — Optional OpenAI Decisions backend.

### 3. 🎙️ On-Device &amp; Local Open-Weight Speech-to-Text (`--stt`)
Keep your voice completely off the cloud:

| Speech Engine | Model / Spec | Download Size | Highlights |
| :--- | :--- | :--- | :--- |
| 🦜 **NVIDIA Parakeet v3** *(ONNX)* | `parakeet:v3` | ~670 MB | Recommended offline model; 25 European languages; zero network after install |
| 🐤 **NVIDIA Canary Flash** *(ONNX)* | `canary:180m-flash` | ~580 MB | Fast offline EN/FR/DE/ES recognition with `--stt-language` support |
| 🤫 **Whisper ONNX** *(Local)* | `whisper:small` / `whisper:turbo` | 250 MB / 1.1 GB | 99 languages completely offline on-device via ONNX Runtime |
| 🏠 **Loopback `whisper.cpp`** | `whisper-local` | Self-hosted | Strict loopback-only (`127.0.0.1` / `::1`) local server—refuses proxies, redirects, and remote hosts |
| ☁️ **Cloud STT** *(Optional)* | `deepseek:asr`, `gemini:<model>`, `groq:<model>`, `openai:<model>` | — | Optional cloud transcription when desired |

### 4. 🎯 Optional Open-Weight Pointer Lane (`OPENSKYDIVE_POINTER=dexter`)
Need pixel-accurate grounding for small open-weight planners? Connect [**Dexter-1 0.8B**](https://huggingface.co/SteelmanLabs/Dexter-1-0.8B) (Apache 2.0) running locally via MLX (~0.95s/step on M1 Pro) or GPU (~0.13s/step on 4090-class hardware). The planner emits `point "Click the Apply button"` and Dexter resolves the coordinates locally through the exact same safety gate.

---

## ⚡ Quick Start &amp; Installation

Version **0.3.0** ships for **macOS 14+ (Apple Silicon)**, **Windows x64 (Preview)**, and **Linux x86_64 (Preview)**.

### 🍎 macOS (One-Line Installer or Build from Source)

**Option A — One-line verified installer (no `sudo`, verifies `SHA256SUMS`):**
```bash
curl -fsSL https://ishandutta2007.github.io/OpenSkydive/install.sh | sh
```

**Option B — Build `.venv` Brain + `OpenSkydive.app` from source (Command Line Tools + Python 3.11+ or [`uv`](https://docs.astral.sh/uv/)):**
```bash
git clone https://github.com/ishandutta2007/OpenSkydive.git && cd OpenSkydive
make app                      # Builds Python brain in .venv + OpenSkydive.app
open clients/macos/build/OpenSkydive.app
```

> 📝 **First launch of unsigned DMG:** OpenSkydive is not notarized with an Apple Developer ID yet. Drag to Applications, open once, then go to **System Settings → Privacy &amp; Security → Open Anyway**. Using `make app` signs with a persistent local identity (`make app-stable`) so macOS keeps your Screen Recording, Accessibility, and Microphone permissions across rebuilds.

### 🐧 Linux &amp; 🪟 Windows (Preview)
- **Windows:** Download `OpenSkydive-windows-x64.msi` from [Releases](https://github.com/ishandutta2007/OpenSkydive/releases/latest). Requires explicit terminal consent before capturing or streaming any frame.
- **Linux (`x86_64`, X11 &amp; Wayland):** Download `OpenSkydive-linux-x86_64.AppImage` (or use `install.sh` to place it in `~/.local/bin/openskydive`):
  ```bash
  chmod +x OpenSkydive-linux-x86_64.AppImage
  ./OpenSkydive-linux-x86_64.AppImage
  ```

### 🧪 Try It Offline in 30 Seconds (No API Keys Required)
```bash
make demo                     # Scripted offline dry run using fake:demo + local decider
make doctor                   # Inspect permissions, local servers, keys, and fixes in plain English
```

---

## 🚀 Running With Open-Weight Models (Recipes)

### 🏠 100% Local &amp; Private Stack (Ollama + Local Decider + Offline Voice)
Nothing leaves your machine—zero API keys, zero cloud telemetry:
```bash
# 1. Pull an open-weight vision-language model in Ollama
ollama pull qwen3-vl:4b-instruct

# 2. Install an offline ONNX speech model (optional, for push-to-talk voice)
openskydive speech-model install parakeet:v3

# 3. Run OpenSkydive completely offline (starts in safe dry-run by default)
openskydive run --dry-run \
  --provider ollama:qwen3-vl:4b-instruct \
  --decider local \
  --text "Open System Settings and check display resolution"

# 4. Or launch the local brain server for OpenSkydive.app with offline voice
openskydive serve \
  --provider ollama:qwen3-vl:4b-instruct \
  --decider local \
  --stt parakeet:v3
```

### ⚡ Self-Hosted vLLM + NVIDIA Nemotron Decision 8B + `whisper.cpp`
```bash
# Planner on vLLM, Safety/Intent Decider on Nemotron 8B, STT on loopback whisper.cpp
export OPENSKYDIVE_NEMOTRON_BASE_URL=http://127.0.0.1:8001/v1
openskydive run --live \
  --provider vllm:Qwen/Qwen3-VL-32B-Instruct \
  --decider nemotron \
  --stt whisper-local \
  --voice
```

### 🌐 OpenRouter / DeepSeek / Gemini / Claude (Zero OpenAI Dependency)
```bash
# OpenRouter planner + OpenRouter Jev decider (one key, zero OpenAI account)
export OPENROUTER_API_KEY="sk-or-..."
openskydive run --dry-run \
  --provider openrouter:anthropic/claude-haiku-5.5 \
  --decider jev:openrouter:typesafe/jev-1.14 \
  --text "Search for Qwen3-VL benchmarks in the browser"

# DeepSeek planner + built-in DeepSeek ASR + structured decider
export DEEPSEEK_API_KEY="sk-..."
openskydive serve --provider deepseek:deepseek-flash --decider structured:deepseek:deepseek-flash --stt deepseek:asr
```

> 🔐 **Authenticated Local Gateways:** Need a bearer token for a custom Ollama gateway? Set `OLLAMA_API_KEY` and point `~/.config/openskydive/config.toml` to your endpoint under `[base_urls]`. See [`.env.example`](.env.example) for all `OPENSKYDIVE_*` overrides.

---

## ⚙️ Architecture &amp; How It Works

OpenSkydive avoids slow turn-by-turn screenshot polling. Instead, it uses a **change-gated streaming pipeline** with **line-by-line command execution** and **overlapped safety scoring**:

```mermaid
flowchart LR
    S["🖥️ Screen Stream<br/>(Change-gated, timestamped)"] --> P
    V["🎙️ Voice / Text<br/>(Partial transcripts / Local STT)"] --> D
    D{"⚖️ Decider Backend<br/>(Local / Nemotron / Jev / Structured)"} --> P
    P["🧠 Planner Model<br/>(Ollama / vLLM / OpenRouter / Any API)"] -->|"Streams 1 command/line"| G
    D --> G
    G["🛡️ Local Safety Gate<br/>(Python + Rust parity rules)"] --> E["⚡ Executor<br/>(Accessibility / HID / Overlay)"]
    E --> M["💻 macOS / Windows / Linux"]
    M -->|"Fresh frames"| S
    U["🛑 Kill Switch: Esc×2<br/>or Mouse/Keyboard Takeover"] -.->|"Instant stop"| E
```

### ✨ Core Capabilities
- 🔀 **Four Execution Modes:**
  - **Dry-run** *(CLI default)* — Plans every command and visualizes the companion target without injecting real input.
  - **Background** *(App default)* — Operates inside the target app via Accessibility APIs while your real cursor stays untouched so you can keep working.
  - **Drive** — Real OS mouse and keyboard control (opt-in in Settings; yields immediately when you move the mouse or type).
  - **Guide** — Explains *"How do I...?"* with spoken/card answers and draws arrows, circles, highlights, and step badges directly on screen without clicking.
- ⚡ **Zero-Model Instant Commands:** Everyday actions (`"scroll down"`, `"next tab"`, `"zoom in"`, `"press cmd+t"`, `"open Safari"`, `"again"`) match locally and execute in **~1 ms** with no model round-trip.
- ⏱️ **Six-Clock Observability (`openskydive replay`):** Every action logs observation, transport, inference, dispatch, app response, and feedback timestamps to local JSONL under `runs/`.
- 🌐 **Multilingual Voice:** Pass `--stt-language es` (`fr`, `de`, `pt-BR`, `ar`, `hi`, `zh`, `ja`, `ko`, `ru`, ...) to transcribe in your language while keeping deterministic English action commands.

---

## 📊 OpenSkydive vs Proprietary Agents

| Feature | 🪂 **OpenSkydive** | 🔒 **OpenAI Skydive** | 🖱️ **HeyClicky** |
| :--- | :--- | :--- | :--- |
| **Open Source** | ✅ **Yes (MIT)** | ❌ No | ❌ No *(old MIT snapshot only)* |
| **Open-Weight &amp; Local Models** | ✅ **First-class** (Ollama, vLLM, LM Studio, Nemotron, Dexter-1, Whisper.cpp, ONNX) | ❌ None | ❌ Vendor-selected |
| **Provider Freedom** | ✅ **Any:** Open-weight local, OpenRouter, DeepSeek, Gemini, Claude, OpenAI-compatible | ❌ OpenAI only | ❌ Chosen by vendor |
| **Platforms** | ✅ **macOS 14+, Windows (preview), Linux (preview)** | 🍎 macOS only | 🍎🪟 macOS &amp; Windows |
| **MCP Server Built-In** | ✅ **Yes** (`openskydive mcp`) | ❌ No | ❌ No |
| **Pricing &amp; Free Tier Limits** | 🆓 **100% Free &amp; Open Source** — $0 software cost; completely free offline with local models, or pay only your own API token usage | 💳 **No free tier** — requires ChatGPT Pro (from **$100/mo**) or Business Premium | 🆓 **Free tier** available with vendor-imposed model/usage limits; **$20/mo** and **$100/mo** paid SaaS plans |

---

## 🔌 MCP Server Integration

Expose your desktop screen, accessibility context, and safety-gated executor as standard **Model Context Protocol (MCP)** tools to **Claude Code**, **Cursor**, **Codex**, or any MCP client:

```bash
# Stdio transport
openskydive mcp

# Local HTTP transport (loopback 127.0.0.1 with mandatory bearer token)
export OPENSKYDIVE_MCP_TOKEN="$(openssl rand -hex 32)"
openskydive mcp --http 127.0.0.1:8766
```

**Cursor (`.cursor/mcp.json`):**
```json
{
  "mcpServers": {
    "openskydive": {
      "command": "openskydive",
      "args": ["mcp"]
    }
  }
}
```

**Claude Code:**
```bash
claude mcp add openskydive -- openskydive mcp
```

| MCP Tool | Purpose |
| :--- | :--- |
| `openskydive_observe` | Read latest screen frame, active label, mode, and running tasks |
| `openskydive_run_task` | Launch a task with `text`, `mode`, and optional `provider` / `decider` |
| `openskydive_task_status` / `openskydive_tasks` | Track or list active tasks |
| `openskydive_act` | Execute command lines through the local safety gate |
| `openskydive_decide` | Query the decision model with typed yes/no or choice questions |
| `openskydive_point` | Delegate a natural-language mouse step to the pointer lane |
| `openskydive_set_mode` / `openskydive_stop` | Switch modes (`dry-run`, `background`, `drive`, `guide`) or abort |

---

## 🛡️ Safety &amp; Privacy Guarantees

OpenSkydive enforces security in **auditable local code** (Python + Rust parity-tested), never trusting the model alone:

- 🛑 **Hardware Kill Switch (`Esc` × 2):** Pressing Escape twice within 1 second immediately halts execution and releases all held keys/buttons. `--live` refuses to start if the input listener cannot attach.
- 🔐 **Irreversible Action Confirmations:** Sending messages/emails, deleting files, purchases/payments, entering credentials, quitting apps, and closing tabs/windows trigger an explicit countdown confirmation pill.
- 🕶️ **Password Field Blackout:** Secure/password field values are never read via Accessibility, and on macOS password regions are masked out of outgoing frames before encoding.
- 🎯 **Private Mode (Single-App Capture):** Restrict capture and Accessibility inspection strictly to one chosen app window—everything else is blacked out.
- 🚫 **Zero Telemetry:** No analytics, no crash-upload phoning home. Timing traces stay locally in `runs/` as JSONL.
- 🔑 **Key Hygiene:** Keys live in your macOS Login Keychain or environment variables—never written to config files or logs, and scrubbed from error messages.

Report security issues responsibly via [SECURITY.md](SECURITY.md).

---

## 📚 Command Grammar &amp; CLI Reference

```text
move X Y            click X Y [left|right|middle] [xN]     double X Y
drag X1 Y1 X2 Y2    scroll X Y DX DY                        type "text"
press KEY[+KEY]     hold KEY | release KEY                  wait MS
press #N            type #N "text"      focus #N             (accessibility element N)
open "Safari"       open "https://..."  open "mailto:..."
point "Click Apply" (optional Dexter-1 pointer lane)
box/circle/ellipse/arrow/line/stroke/step/label/card/pen/marker/answer  (Guide overlay)
```

Useful CLI subcommands:
- `openskydive doctor` — Check OS permissions, local Ollama/vLLM/Whisper endpoints, and API key visibility.
- `openskydive doctor --ping` — Test live connectivity across configured providers.
- `openskydive models` — Inspect cataloged models and benchmark picks ([`BENCHMARKS.md`](BENCHMARKS.md)).
- `openskydive speech-model install <model>` — Download and SHA-256 verify offline ONNX speech models.
- `openskydive notes add <app> "<note>"` — Store per-app instructions (`~/.openskydive/app-notes.json`).
- `openskydive replay runs/` — Print the 6-clock latency breakdown for recent runs.
- `openskydive bench` / `openskydive bench live` — Measure capture, planner, and end-to-end latency.

---

## ❓ Frequently Asked Questions (FAQ)

<details>
<summary><strong>Do I need an OpenAI account or API key to use OpenSkydive?</strong></summary>
<br>
<strong>No.</strong> OpenSkydive is completely decoupled from OpenAI. You can run 100% locally with <strong>Ollama</strong>, <strong>vLLM</strong>, or <strong>LM Studio</strong> for vision/planning, <strong>NVIDIA Nemotron</strong> or <code>local</code> heuristics for safety decisions, and <strong>Parakeet v3</strong>, <strong>Canary</strong>, or <code>whisper.cpp</code> for offline voice. Or plug in OpenRouter, DeepSeek, Gemini, or Anthropic keys.
</details>

<details>
<summary><strong>Which open-weight vision models work best?</strong></summary>
<br>
Models in the <code>qwen3-vl</code>, <code>qwen2.5vl</code>, <code>qwen3.5</code>, <code>holo</code>, <code>llama3.2-vision</code>, <code>minicpm-v</code>, <code>gemma3</code>, and <code>mistral-small3</code> families are supported out of the box on Ollama, vLLM, and LM Studio. For sub-second coordinate grounding alongside smaller planners, enable the optional <strong>Dexter-1 0.8B</strong> pointer lane.
</details>

<details>
<summary><strong>What actually leaves my computer?</strong></summary>
<br>
<ul>
  <li><strong>Local-only stack (<code>ollama:</code> + <code>local</code>/<code>nemotron</code> + <code>parakeet:v3</code>/<code>whisper-local</code>):</strong> <em>Nothing</em> leaves your machine.</li>
  <li><strong>Cloud provider stack:</strong> Only the newest change-gated screenshot (or single app window in Private mode), Accessibility text (excluding password fields), and your request go to the exact provider you explicitly consented to.</li>
</ul>
</details>

<details>
<summary><strong>Do I need Xcode to build on macOS?</strong></summary>
<br>
No—Apple's Command Line Tools (<code>xcode-select --install</code>) build and test the entire Swift app and Python brain via <code>make app</code>.
</details>

---

## 🛠️ Contributing &amp; Testing

Contributions are welcome! All tests run offline using synthetic frames, fake providers, and mocked HTTP transports. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and [`clients/MONOREPO.md`](clients/MONOREPO.md) for Rust Windows/Linux client details.

```bash
make test                     # Run Python & Swift test suites
make test-clients             # Run Rust workspace tests (core, gate, lines, windows, linux)
make ci                       # Full local CI gate (lint, schema, coverage, Rust, security)
```

---

## 📄 License

**MIT License** — see [LICENSE](LICENSE).

Optional pointer-lane integration supports [Dexter-1 0.8B](https://huggingface.co/SteelmanLabs/Dexter-1-0.8B) by Steelman Labs ([Apache 2.0 server](https://github.com/Steelman-Labs/dexter)), self-hosted separately by the user.
