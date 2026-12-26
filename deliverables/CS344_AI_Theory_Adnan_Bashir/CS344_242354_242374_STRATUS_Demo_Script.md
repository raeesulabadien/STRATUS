# CS344 Artificial Intelligence — 1-Minute Demo Video Directive Script

- **Course:** CS344 — Artificial Intelligence (Theory)
- **Instructor:** Adnan Bashir
- **Team:** Muhammad Raees Ul Abadien (`242354`), Sana Sadiq (`242374`)
- **Strict Target Duration:** **60 seconds (0:55 – 1:00)**
- **Visual Assets Used:**
  1. **One-Slide Presentation:** `deliverables/CS344_AI_Theory_Adnan_Bashir/CS344_242354_242374_STRATUS_Slide.pdf` (Full-Screen PDF viewer)
  2. **Live Web Console:** `http://127.0.0.1:8000` (started via `start_stratus.bat`)
- **Save Recorded Video As:** `deliverables/CS344_AI_Theory_Adnan_Bashir/CS344_242354_242374_STRATUS_Demo.mp4`

---

## Pre-Recording Setup (Takes 30 Seconds)

1. Start STRATUS via `start_stratus.bat` and wait until `http://127.0.0.1:8000` opens and loads.
2. In the browser, click the **Local Path & Demos** tab so the **`Insecure Aws Stack`** and **`Hardened Aws Stack`** buttons are ready for single-click execution.
3. Open `CS344_242354_242374_STRATUS_Slide.pdf` in Edge/Chrome/Acrobat in **Full Screen (`F11` or `Ctrl+L`)**.
4. Test `Alt+Tab` once so switching from the 1-Slide PDF to the Browser takes under half a second.
5. Keep a timer visible on your phone — **spoken script below is ~145 words (~58 seconds at a clear, natural pace)**.

---

## Exact Second-by-Second Recording Script (0:00 – 1:00)

| Time | Screen / Window | Exact Action on Screen | Spoken Script (Read Naturally) |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:15** | **1-Slide PDF** (`CS344_242354_242374_STRATUS_Slide.pdf`) | Hold full-screen on the slide. Let the viewer see the title, pipeline, and metrics. | "Hello, I am Raees Ul Abadien with Sana Sadiq, presenting **STRATUS** — an offline AWS Terraform security platform combining Checkov static rules with our fine-tuned **CodeBERT v2** model trained on 325,000 deduplicated AWS files." |
| **0:15 – 0:30** | **Live Web UI** (`127.0.0.1:8000` → `New Scan` → `Overview`) | Press `Alt+Tab` to browser. Click **`Insecure Aws Stack`**. Wait ~2s as **Overview** loads (`91.5/100 CRITICAL`, `21 Corroborated`). | "Here is STRATUS running 100% offline on CPU. Scanning our 3-file insecure AWS stack executes Checkov and CodeBERT v2 in parallel — scoring **91.5 CRITICAL** with 43 issues, 21 corroborated by both engines and zero fake AI line numbers." |
| **0:30 – 0:40** | **Live Web UI** (`Findings` → CTI Drawer) | Click **`Findings`**, click the **`Corroborated`** chip, click the top row to slide open the **CTI Drawer**, pause 2s on MITRE ATT&CK + HCL fix, then click **`Close`**. | "Clicking any corroborated finding combines exact Checkov lines with CodeBERT confidence, offline MITRE ATT&CK context, and a ready-to-paste Terraform fix." |
| **0:40 – 0:51** | **Live Web UI** (`New Scan` → `Hardened Aws Stack`) | Click **`New Scan`** → **`Local Path & Demos`** → click **`Hardened Aws Stack`**. Pause on **Overview** showing sharply lower risk and **`AI Flags: 0`**. | "In contrast, scanning our hardened AWS stack drops risk sharply and raises **zero AI flags**, confirming real separation rather than blind alerting." |
| **0:51 – 1:00** | **Live Web UI** (`Threat Intel PDF` Preview) | Click **`Threat Intel PDF`** (top-right quick button or **`Reports` → `Preview PDF`**). Flash the executive PDF for 3–4 seconds and stop recording at `1:00`. | "Every scan exports an executive Threat Intelligence PDF automatically. Across 34,712 unseen files, CodeBERT v2 achieved **0.9598 Macro ROC-AUC** and **86% Checkov agreement** — completely offline. Thank you." |

---

## Submission Checklist for CS344 (Adnan Bashir)
Verify all files inside `deliverables/CS344_AI_Theory_Adnan_Bashir/` before submitting:
- [x] `CS344_242354_242374_STRATUS_Report.pdf` *(2-page report, Instructor: Adnan Bashir)*
- [x] `CS344_242354_242374_STRATUS_Slide.pdf` *(1-slide overview, Instructor: Adnan Bashir)*
- [ ] `CS344_242354_242374_STRATUS_Demo.mp4` *(Record using this script & save right here!)*
