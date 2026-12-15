# UAMT – Ultimate Auto Android App Modding Toolkit

[![GitHub Stars](https://img.shields.io/github/stars/VarshaWanjari0/Auto-Android-App-Modding-Tool?style=for-the-badge&logo=github&color=yellow)](https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/stargazers)
[![Android App Downloads](https://img.shields.io/github/downloads/VarshaWanjari0/Auto-Android-App-Modding-Tool/total?style=for-the-badge&logo=android&label=APK%20Downloads&color=brightgreen)](https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases)
[![Latest Release](https://img.shields.io/github/v/release/VarshaWanjari0/Auto-Android-App-Modding-Tool?style=for-the-badge&label=Latest%20APK&color=blue)](https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases/tag/2.0)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/uamt?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=PyPI%20downloads)](https://pepy.tech/projects/uamt)

## 🚀 Native Android App v2.0 Released (~2 MB) — Lightweight GUI!

UAMT now ships a **native Android 9+ app (~2.17 MB)** for a fast, lightweight GUI — no Termux setup required to inspect, patch, align, and sign APKs directly on your phone!

[![Download UAMT v2.0 APK (~2 MB)](https://img.shields.io/badge/Download%20APK-UAMT%20v2.0%20(~2%20MB)-00C853?style=for-the-badge&logo=android&logoColor=white)](https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases/download/2.0/UAMT-2.0-release.apk)
[![View Releases](https://img.shields.io/badge/GitHub-All%20Releases-24292F?style=for-the-badge&logo=github)](https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases)
[![Source Code](https://img.shields.io/badge/Source-uamt--v2-0284C7?style=for-the-badge&logo=androidstudio&logoColor=white)](uamt-v2/)

### ✨ What’s Inside UAMT v2.0 (Android App)
- ⚡ **Lightweight (~2.17 MB APK):** Pure Kotlin + AndroidX UI, built for speed on Android 9+ (`minSdk 28`).
- 🧩 **Frida Gadget & Custom `.so` Injection:** Supports `Listen`, `Wait`, pre-injected `.js` `Script` (`libfscr.so`), custom JSON config, and multi-ABI native libraries.
- 🤖 **Smart Native ELF + DEX Fallback:** Patches `libil2cpp.so` / `libunity.so` / `lib<AppName>.so` via ELF `DT_NEEDED`, or automatically falls back to `DEX` `System.loadLibrary()` injection.
- 🛠️ **Built-in Tools:** APK Inspector, Frida Gadget downloader + TCP connection tester, Manifest toggles (`Force Debuggable`, `Allow Backup`, `Allow Cleartext HTTP`), fast raw-copy 16KB/4B `ZipAlign`, and v1/v2/v3 `apksig` signing.

> 💡 **Using Frida Listen Mode (`127.0.0.1:27042`) from Termux?**
> Install **`frida-python` (`frida` / `frida-tools`)** in Termux matching the **exact same version** as the Frida Gadget injected into your target APK so the client and Gadget handshake cleanly. *(Or use **Script mode** in the UAMT app to bundle your `.js` straight inside the APK without needing any CLI!)*

---

## 💻 CLI / Termux Version (`uamt1.3.1.py`)

NO ROOT NEEDED ✅
---
UAMT is a powerful **Termux-based Android modding toolkit** that allows you to inject **Frida Gadget** and **custom native libraries**, patch APKs, rebuild, align, and sign them directly on your Android device.

It is designed to be **fast, stable, and easy to use**, featuring a **full-screen interactive TUI**, smart auto-detection, and **automatic dependency installation**.

📦 Installation
---
Install via pip(first install python):

```pip install uamt```

Then run:

```uamt``` to run the tool

---
Updates are paused until March 2026
---


---

✨ Features
---

🧩 Injection
---
⚡ Inject Frida Gadget

Listen mode

Wait mode

Pre-injected script


🧬 Inject any custom .so native library
---

📥 Download and inject Frida Gadget for multiple ABIs at once



---

🧠 Smart Detection
---
🤖 Automatically detects the best injection method:

🔵 Native injection using patchelf

🟣 Smali injection using APKEditor


🔍 Detects main native libraries such as:

libil2cpp.so

libunity.so

and more




---

🛠️ Tools & Build System
---
📦 Auto-download and unpack Frida Gadget

🏗️ Full APK rebuild pipeline:
---
zipalign

v1 / v2 / v3 signing



---

🎨 Interface
---
🎨 Colorful curses-based full-screen TUI

📂 Built-in file picker

✨ Improved layout and visual polish



---

🛡️ Safe Modding
---
🔐 Automatically adds missing INTERNET permission

🧯 Reduces common APK breaking issues



---

⚙️ Automation
---
🚀 One-time automatic installation of all required dependencies

🔌 One-tap connection to Frida Gadget

📱 Optimized for Termux environments



---

🆕 What’s New
---
Check out our latest updates, features, and full list of items in the catalog!

👉 **[View Full Catalog](catalog.md)**




---

📱 Requirements

📦 Termux (latest version)


Run once:

termux-setup-storage

> ℹ️ On first launch, go through the Install / Update option and then the
Download Frida Gadget option with an active internet connection to automatically set up all dependencies.


---

🔍 Use Cases
---
🧩 Android APK modding

⚡ Frida Gadget injection

🧬 Native library injection

🔍 Reverse engineering

🛡️ Android security research

📱 Termux-based workflows



---

⚠️ Disclaimer
---
UAMT is intended for educational, research, and authorized testing purposes only.
Do not use this tool on applications you do not own or have permission to modify.
