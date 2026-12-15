<div align="center">

# 🛠️ UAMT — Ultimate Android App Modding Toolkit

**No-Root Android APK Modding App (~2 MB) & Termux CLI — Frida Gadget Injector, Native ELF/DEX Patcher, APK Inspector, ZipAlign & v1/v2/v3 APK Signer**

<p>
  <a href="https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/stargazers">
    <img src="https://img.shields.io/github/stars/VarshaWanjari0/Auto-Android-App-Modding-Tool?style=for-the-badge&logo=github&label=Stars&color=F59E0B&labelColor=111827" alt="GitHub Stars" />
  </a>
  <a href="https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases/latest">
    <img src="https://img.shields.io/github/v/release/VarshaWanjari0/Auto-Android-App-Modding-Tool?style=for-the-badge&logo=android&logoColor=white&label=Android%20App&color=2563EB&labelColor=111827" alt="Latest Android Release" />
  </a>
  <a href="https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases">
    <img src="https://img.shields.io/github/downloads/VarshaWanjari0/Auto-Android-App-Modding-Tool/total?style=for-the-badge&logo=githubsponsors&logoColor=white&label=APK%20Downloads&color=10B981&labelColor=111827" alt="Native App Downloads" />
  </a>
  <a href="https://pepy.tech/projects/uamt">
    <img src="https://img.shields.io/pepy/dt/uamt?style=for-the-badge&logo=pypi&logoColor=white&label=PyPI%20Downloads&color=06B6D4&labelColor=111827" alt="PyPI Downloads" />
  </a>
</p>

<p>
  <img src="https://img.shields.io/badge/Android-9%2B%20(No%20Root)-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android 9+" />
  <img src="https://img.shields.io/badge/APK%20Size-~2%20MB-7C3AED?style=flat-square" alt="2MB APK" />
  <img src="https://img.shields.io/badge/Frida-Gadget%20%7C%20Listen%20%7C%20Script-EF4444?style=flat-square" alt="Frida Support" />
  <img src="https://img.shields.io/badge/Signing-v1%20%2F%20v2%20%2F%20v3%20apksig-0EA5E9?style=flat-square" alt="APK Signing" />
  <img src="https://img.shields.io/github/last-commit/VarshaWanjari0/Auto-Android-App-Modding-Tool?style=flat-square&color=F97316" alt="Last Commit" />
</p>

### 🚀 Native Android App Released (~2 MB) — Lightweight On-Device GUI!

Inspect APKs, inject **Frida Gadget** or custom `.so` libraries (Native ELF64/32 + DEX fallback), toggle manifest debug flags, **ZipAlign** (16KB/4B), and **sign APKs (v1/v2/v3)** directly on Android 9+ with **no root** and **no Termux setup**.

<p>
  <a href="https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases/latest/download/UAMT-latest.apk">
    <img src="https://img.shields.io/badge/Download%20Latest%20APK-~2%20MB%20%E2%80%A2%20Android%209%2B-16A34A?style=for-the-badge&logo=android&logoColor=white" alt="Download Latest UAMT APK" />
  </a>
  <a href="https://github.com/VarshaWanjari0/Auto-Android-App-Modding-Tool/releases/latest">
    <img src="https://img.shields.io/badge/Release%20Notes-All%20Assets-1E293B?style=for-the-badge&logo=github&logoColor=white" alt="Release Notes" />
  </a>
  <a href="uamt-v2/">
    <img src="https://img.shields.io/badge/Source%20Code-uamt--v2-0284C7?style=for-the-badge&logo=kotlin&logoColor=white" alt="Android Source" />
  </a>
</p>

</div>

---

## 📱 Native Android App (v2.0) vs Termux CLI (`uamt`)

| Feature | 📱 **UAMT Native App (~2 MB)** | 💻 **Termux CLI (`uamt1.3.1.py`)** |
| :--- | :--- | :--- |
| **Interface** | Lightweight native Android 9+ Material-dark GUI | Full-screen Python curses TUI |
| **Setup** | Install APK once (~2 MB) — zero dependencies | `pip install uamt` + Termux tools |
| **Injection Engine** | Pure-Kotlin **ELF64/32 `DT_NEEDED`** + **`smali-dexlib2`** DEX fallback | `patchelf` + `APKEditor` |
| **Frida Modes** | Listen (`host:port`), Wait, Pre-injected `.js` Script (`libfscr.so`), Custom JSON | Listen, Wait, Pre-injected `.js` Script |
| **APK Tools** | APK Inspector, Frida Gadget Downloader, TCP Tester, Raw-Copy 16KB ZipAlign + `apksig` | Auto Gadget Downloader, ZipAlign + `apksigner` |
| **Manifest Flags** | `Force Debuggable`, `Allow Backup`, `Allow Cleartext HTTP`, Auto `INTERNET` | Auto `INTERNET` permission |

> ⚠️ **Important for Frida Listen Mode (`127.0.0.1:27042`) in Termux:**
> To attach from Termux using `frida -H 127.0.0.1:27042 -n Gadget`, install **`frida-python` (`frida` / `frida-tools`)** in Termux with the **exact same version** as the Frida Gadget injected into your APK.
> Don't want a CLI? Use **Script mode** inside UAMT to pack your `.js` file straight into the APK as `libfscr.so`.

---

## 💻 Termux CLI Version (`uamt`)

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
