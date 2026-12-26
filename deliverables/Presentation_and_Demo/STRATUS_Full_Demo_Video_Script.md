# STRATUS — Full Project Demo Video Directive Script (PPT + Live Web UI)

- **Target Duration:** ~5 minutes (4:45 – 5:30)
- **Visual Assets Used:**
  1. **14-Slide Presentation:** `deliverables/Presentation_and_Demo/STRATUS_Presentation.pptx` (PowerPoint Slide Show mode)
  2. **Live Web Console:** `http://127.0.0.1:8000` (started via `start_stratus.bat`)
- **Recommended Output File:** `deliverables/Presentation_and_Demo/STRATUS_Full_Demo.mp4` (1920×1080, 30 fps)

---

## Pre-Recording Setup Checklist (Do This Before Hitting Record)

1. **Launch STRATUS first and wait for ready:**
   - Double-click `start_stratus.bat` (or run `.\.venv\Scripts\python.exe run_dashboard.py --open`).
   - Wait until the terminal shows `[STRATUS] All engines ready!` and `http://127.0.0.1:8000` opens in your browser.
   - *(Tip: Do one quick warm-up scan before recording if you want, or keep Scan History empty so every scan appears fresh on camera.)*
2. **Prepare the Browser Window (`http://127.0.0.1:8000`):**
   - Set browser zoom to **100%**, hide bookmarks bar (`Ctrl+Shift+B`), close unrelated tabs, and stay on the **New Scan** view with **Light Theme** (cleanest on video).
   - Click the **Local Path & Demos** tab once to confirm both sample buttons (`Insecure Aws Stack` and `Hardened Aws Stack`) are visible.
3. **Prepare PowerPoint (`STRATUS_Presentation.pptx`):**
   - Open `STRATUS_Presentation.pptx` and press `F5` (Slide Show from Slide 1).
   - Practice one clean `Alt+Tab` switch between PowerPoint Slide Show and your Browser window.
4. **Copy the Live HCL Snippet to Your Clipboard (for Scene 11):**
   ```hcl
   resource "aws_security_group" "demo_open_ssh" {
     name        = "allow_world_ssh"
     description = "Unrestricted SSH ingress"
     ingress {
       from_port   = 22
       to_port     = 22
       protocol    = "tcp"
       cidr_blocks = ["0.0.0.0/0"]
     }
   }
   ```
5. **Recording Tool:** OBS Studio (Display Capture at 1080p) or Clipchamp / Windows Snipping Tool screen recorder with your microphone active.

---

## Scene-by-Scene Directive Script

### PART 1 — Introduction, Problem & Solution (PowerPoint Slides 1–3)

#### Scene 1 · `0:00 – 0:18` · `[SCREEN: PPT Slide 1 — Title Slide]`
- **[ACTION]:** Hold on Slide 1.
- **[SPEAK]:**
  > "Assalam-o-Alaikum. I am Muhammad Raees Ul Abadien, presenting **STRATUS** — our offline, dual-engine AWS Terraform security analysis and Cyber Threat Intelligence platform built at the National Cyber Security Academy, Air University. STRATUS combines deterministic Checkov static analysis, our independently fine-tuned CodeBERT v2 model, and an offline MITRE ATT&CK threat intelligence engine — all running locally on CPU in under two and a half seconds."

#### Scene 2 · `0:18 – 0:42` · `[SCREEN: PPT Slide 2 — Problem Statement]`
- **[ACTION]:** Advance to **Slide 2**. Pause 1 second on the three gap cards.
- **[SPEAK]:**
  > "Cloud teams deploy entire AWS environments with a single `terraform apply`. One misconfigured security group, public S3 bucket, or wildcard IAM policy exposes production infrastructure immediately. Existing tools leave three gaps: static scanners give flat pass/fail alerts with no continuous risk scoring, they provide zero adversary or kill-chain context, and cloud LLM scanners force teams to upload private infrastructure code to third-party APIs."

#### Scene 3 · `0:42 – 1:02` · `[SCREEN: PPT Slide 3 — Proposed Solution]`
- **[ACTION]:** Advance to **Slide 3**.
- **[SPEAK]:**
  > "STRATUS closes all three gaps completely offline. For every Terraform input, Checkov and our 124.6-million-parameter CodeBERT v2 model run concurrently in parallel. Our consolidation layer merges their findings honestly without fabricating line numbers, enriches them offline against MITRE ATT&CK, CWE, and CIS AWS controls, and exports executive PDFs."

---

### PART 2 — Engineering Rigor: v1 Audit, Dataset & Model (PowerPoint Slides 4–6)

#### Scene 4 · `1:02 – 1:28` · `[SCREEN: PPT Slide 4 — Engineering Iteration (v1 → v2)]`
- **[ACTION]:** Advance to **Slide 4**. Briefly hover or point to the `9 → 62` and `816k → 0` stat cards.
- **[SPEAK]:**
  > "Our biggest engineering breakthrough came from auditing our own first prototype. Version 1 reported 0.67 F1 on paper, but a manual data audit uncovered four critical defects: a mislabeled AWS rule, 54.6% dropped security findings creating false-clean files, unshuffled streaming that skipped secure repos, and over 816,000 duplicate boilerplate files leaking across train and test splits. Rebuilding v2 expanded verified rule coverage from 9 to 62 Aqua AVD rules, eliminated all leakage, cut GPU training time from 6 hours to 92 minutes, and tripled live corroboration on our demo stack."

#### Scene 5 · `1:28 – 1:48` · `[SCREEN: PPT Slide 5 — Dataset Engineering]`
- **[ACTION]:** Advance to **Slide 5**.
- **[SPEAK]:**
  > "We streamed all 124,812 repositories from `galcan/terraform_sec`, retained 62,716 valid AWS projects, removed 59,532 description-only hygiene rules, excluded 1,654 unmapped-tail files to prevent false-clean poisoning, and deduplicated by SHA-256 hash down to 325,743 unique files split 80/10/10 by project ID with verified zero project or hash overlap."

#### Scene 6 · `1:48 – 2:10` · `[SCREEN: PPT Slide 6 — Model Architecture & Training]`
- **[ACTION]:** Advance to **Slide 6**.
- **[SPEAK]:**
  > "Because 42.9% of Terraform files exceed CodeBERT's 512-token limit, we implemented Head+Tail tokenization — keeping the first 384 and last 126 tokens so headers and trailing resource blocks are both preserved. We trained six independent Sigmoid outputs with smoothed `sqrt(neg/pos)` class weights, tuned per-category thresholds strictly on the validation set, and exported standard offline `model.safetensors` weights."

---

### PART 3 — System Architecture & Honest Consolidation (PowerPoint Slides 7–8)

#### Scene 7 · `2:10 – 2:32` · `[SCREEN: PPT Slide 7 & Slide 8]`
- **[ACTION]:** Advance to **Slide 7** (6 seconds), then advance to **Slide 8** (16 seconds).
- **[SPEAK]:**
  > *(Slide 7)* "FastAPI preloads CodeBERT v2 and Checkov once at startup and executes both engines in parallel threads per scan."
  > *(Slide 8)* "Our consolidation engine enforces strict evidence honesty. Findings matching on both file and category are marked `BOTH_CORROBORATED` and receive a risk boost. Deterministic checks stay `CHECKOV_ONLY`, and neural-only detections remain `AI_ONLY` at file level — we never invent fake line numbers for AI predictions."

---

### PART 4 — Live Web UI Working Showcase (Browser: `http://127.0.0.1:8000`)

#### Scene 8 · `2:32 – 3:05` · `[SCREEN: Browser — New Scan → Insecure AWS Stack → Overview]`
- **[ACTION]:**
  1. Press `Alt+Tab` to switch cleanly to the live **STRATUS Web Console** (`http://127.0.0.1:8000`).
  2. Click the **Local Path & Demos** tab (if not already selected).
  3. Click the **`Insecure Aws Stack`** sample button — watch the 4-stage pipeline progress strip (`1 Dual-Engine Scan → 2 Consolidate → 3 CTI Enrichment → 4 PDF Reports`) complete automatically and jump to **Overview**.
  4. Pause briefly on the **Executive Risk Posture** gauge (`91.5 / 100 CRITICAL`), **Dual-Engine Coverage** (`21 Corroborated`, `22 Checkov Only`, `0 AI Only`), **6-Category Risk Breakdown**, and **Execution Telemetry** (point out `< 1 ms` CTI enrichment).
- **[SPEAK]:**
  > "Now let's see STRATUS running live — 100% offline on my laptop CPU. From the Security Operations Console, engineers can upload `.tf` files or `.zip` archives, scan local directories, or paste raw HCL. Let's run our 3-file `Insecure AWS Stack`. Both Checkov and CodeBERT v2 run concurrently, consolidate findings, enrich threat intelligence, and generate two PDFs automatically. On the Overview tab, our Composite Risk Posture is **91.5 out of 100 — CRITICAL**, with 43 total findings: 21 corroborated by both engines, 22 Checkov-only, and zero fabricated AI line numbers. Look at the Execution Telemetry — offline CTI enrichment finished in under one millisecond."

#### Scene 9 · `3:05 – 3:38` · `[SCREEN: Browser — Findings Register & Slide-Over CTI Drawer]`
- **[ACTION]:**
  1. Click **`Findings`** in the top navigation bar.
  2. Click the **`Corroborated`** filter chip under `Source` to isolate dual-engine hits.
  3. Click the top finding row (e.g., `aws_security_group.open_admin_sg` or `aws_iam_policy.wildcard_admin` or `aws_s3_bucket.public_exports`) to open the **Slide-Over CTI & Remediation Drawer**.
  4. Scroll slowly inside the drawer so viewers clearly see: exact Checkov file & line range, CodeBERT v2 confidence score, MITRE ATT&CK techniques, attack kill-chain scenario, CIS AWS / CWE IDs, and the copy-ready Terraform HCL fix.
  5. Click **`Close`** on the drawer.
- **[SPEAK]:**
  > "Switching to the Findings Register, I can filter strictly for **Corroborated** detections. Clicking any row opens our Threat Intelligence drawer. Notice the transparency: Checkov supplies the exact AWS resource and line range, CodeBERT v2 supplies the calibrated semantic risk confidence, and our offline CTI engine immediately attaches the MITRE ATT&CK technique, adversary kill-chain impact, CIS AWS benchmark control, and a copy-ready Terraform HCL fix."

#### Scene 10 · `3:38 – 3:58` · `[SCREEN: Browser — Threat Intel Tab]`
- **[ACTION]:**
  1. Click **`Threat Intel`** in the top navigation bar.
  2. Pause 5 seconds on the **MITRE ATT&CK** table (15 mapped techniques).
  3. Click **`Attack Scenarios`** sub-tab (pause 5 seconds on the kill-chain briefing cards).
  4. Click **`CIS AWS & CWE`** sub-tab (pause 5 seconds on the side-by-side compliance tables).
- **[SPEAK]:**
  > "In the Threat Intel view, security analysts get an aggregated MITRE ATT&CK for Cloud matrix across the entire scan, prioritized attack scenario briefings explaining how misconfigurations chain into account takeover, and full CIS AWS Foundations and CWE compliance tables."

#### Scene 11 · `3:58 – 4:32` · `[SCREEN: Browser — Hardened Stack Contrast + Live Paste HCL + PDF Preview]`
- **[ACTION]:**
  1. Click **`New Scan`** → **`Local Path & Demos`** → click **`Hardened Aws Stack`**.
  2. On **Overview**, point briefly to the sharply lower risk posture and **0 AI flags** (`AI Flags: 0`).
  3. Click **`New Scan`** → **`Paste HCL`** tab → click inside the editor and press `Ctrl+V` (your pre-copied open-SSH security group snippet) → click **`Analyze Snippet`**.
  4. Watch it complete in under 1 second and show corroborated `NETWORK_RISK` findings!
  5. Click **`Reports`** in the top navigation bar → click **`Preview PDF`** on the **`Final Threat Intelligence PDF`** card → scroll gently down 1–2 pages to show the formatted executive report → click **`Close`**.
- **[SPEAK]:**
  > "To verify that STRATUS isn't blindly flagging every Terraform file, let's scan our **Hardened AWS Stack** with KMS encryption, versioning, logging, and S3 public access blocks. Risk drops sharply and CodeBERT raises **zero AI flags**. Engineers can also paste raw HCL directly — here is an open `0.0.0.0/0` SSH security group. STRATUS scans, corroborates, and maps it in under one second on CPU. Finally, under **Reports**, every scan automatically persists Consolidated JSON, Consolidated PDF, and our executive **Final Threat Intelligence PDF**, ready for immediate preview or download, alongside full Scan History."

---

### PART 5 — Evaluation Results & Conclusion (PowerPoint Slides 11–14)

#### Scene 12 · `4:32 – 5:10` · `[SCREEN: PPT Slides 11, 12, 13, 14]`
- **[ACTION]:**
  1. `Alt+Tab` back to PowerPoint and jump/advance directly to **Slide 11** *(Held-Out Evaluation)* (12s) — *(you can skip Slides 9–10 since you already showcased live CTI in the UI, or flash Slide 9 for 3 seconds if desired)*.
  2. Advance to **Slide 12** *(7 Unseen Snippets)* (8s).
  3. Advance to **Slide 13** *(Live Validation & Windows Cross-Drive Fix)* (10s).
  4. Advance to **Slide 14** *(Conclusion & Impact)* (8s).
- **[SPEAK]:**
  > *(Slide 11)* "Back to our quantitative evaluation: across 34,712 completely unseen, deduplicated AWS Terraform files, CodeBERT v2 achieved **0.9598 Macro ROC-AUC** — above 0.94 across every single category — and **86% inter-engine agreement** with Checkov on a 50-file test benchmark with zero AI-only false alerts."
  > *(Slide 12)* "Across seven standalone unseen snippets, vulnerable configurations scored 0.78 to 0.96, while a hardened S3 bucket dropped to 0.0319."
  > *(Slide 13)* "On an unseen synthetic 13-resource AWS file generated outside our dataset, STRATUS corroborated **39 of 48 Checkov findings — 81.3%** — and generated both PDFs in **2.18 seconds** on CPU after we resolved a Windows cross-drive Checkov path bug."
  > *(Slide 14)* "In summary, STRATUS delivers fast, private, and threat-aware AWS Terraform security completely offline on standard laptop hardware. Thank you for watching."

---

## Quick Pacing & Quality Tips
- **Do not rush clicks:** Wait 1–2 seconds after each tab change so viewers can read the numbers clearly.
- **No editing needed:** If you use `Alt+Tab` cleanly between PowerPoint (F5) and Chrome/Edge, you can record the entire 5-minute demo in one continuous take!
- **Quick slide jump in PowerPoint:** While in Slide Show mode, typing `11` and pressing `Enter` jumps straight to Slide 11 after returning from the browser!
