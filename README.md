# Gunra Ransomware (Conti-based) Decryption Tool

> **이 도구는 PurpleHound 팀의 "Conti 기반 Gunra 랜섬웨어 리눅스 변종 심층 분석 보고서"에 기반하여 제작되었습니다. 전체 분석 내용이 궁금하시다면 아래 블로그 링크를 참조해 주십시오.**
>
> **[➡️ 전체 분석 보고서 읽기 (블로그 링크)](https://shrouded-homburg-2b9.notion.site/Conti-Gunra-25adb4613e5b8025b7dee961eff124b4)**
> **[➡️ 78ResearchLab 홈페이지](https://www.78researchlab.com/)**

![C](https://img.shields.io/badge/language-C-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

A proof-of-concept decryption tool for a specific variant of the Gunra ransomware. This tool exploits a critical vulnerability in the ransomware's key generation logic, allowing for the full recovery of encrypted files under certain conditions.

**Target Ransomware Variant:**
* **SHA256:** `22c47ec98718ab243f2f474170366a1780368e084d1bf6adcd60450a9289e4be`

---

## 🚨 Disclaimer

This tool is published for **educational and research purposes only**. It is intended to aid cybersecurity researchers and victims of this specific ransomware variant. The author is not responsible for any misuse or damage caused by this tool. Use it at your own risk and only on systems you are authorized to access.

---

## 📖 How It Works

The Gunra ransomware variant targeted by this tool contains a fatal flaw in its `generate_rand` function. Instead of generating a cryptographically secure 32-byte key and 12-byte nonce, it repeatedly calls `srand(time(0))` within a loop. This results in the key and nonce being composed of a single, repeating byte value (e.g., `0xCC` repeated 32 times).

This reduces the key space from 2²⁵⁶ to a mere 2⁸ (256) possibilities. This tool leverages this vulnerability using a **Known-Plaintext Attack**.

The decryption process is divided into two phases:

1.  **Phase 1: Key Byte Identification**
    * The tool searches for an encrypted PDF file (`.pdf.ENCRT`) in the specified directory.
    * It then attempts to decrypt the first 4 bytes of the file using all 256 possible key bytes (from `0x00` to `0xFF`).
    * If the decrypted result matches the known PDF file header (`%PDF`), the correct key byte is identified.

2.  **Phase 2: Batch Decryption**
    * Using the single key byte found in Phase 1, the tool reconstructs the full key and nonce.
    * It then iterates through all files with the `.ENCRT` extension in the directory and decrypts them using the recovered key.

For maximum accuracy, the ChaCha20 implementation used in this tool was directly reverse-engineered and extracted from the original ransomware binary.

---

## 🚀 Getting Started

### Prerequisites

You will need a C compiler, such as **GCC**, installed on your system.

### Compilation

1.  Clone this repository or download the `gunra_decrypter.c` file.
2.  Open a terminal or command prompt in the directory containing the file.
3.  Compile the program using the following command:

    ```bash
    gcc -o gunra_decrypter gunra_decrypter.c
    ```

### Usage

Run the compiled program from the terminal, providing the path to the directory containing the encrypted files as the only argument.

```bash
./gunra_decrypter /path/to/encrypted/files
```

**Example:**

```bash
./gunra_decrypter ./infected_documents
```

#### Example Output (Success)
```
=====================================================
  Gunra Ransomware (Conti-based) Decryption Tool
  Proof-of-Concept for Known-Plaintext Attack
=====================================================

--- PHASE 1: FINDING ENCRYPTION KEY ---
 [+] Found PDF probe file: ./infected_documents/report.pdf.ENCRT
 [*] Starting brute-force attack with 256 key candidates...
 [+] SUCCESS! Key byte found: 0xcc

--- PHASE 2: BATCH DECRYPTING ALL FILES ---
 [*] Processing report.pdf.ENCRT... -> Decrypted to ./infected_documents/report.pdf (Original deleted)
 [*] Processing image.jpg.ENCRT... -> Decrypted to ./infected_documents/image.jpg (Original deleted)

 [+] Decryption finished. 2 files were processed.

[+] All tasks completed.
```

#### Example Output (Failure)
```
--- ATTACK FAILED ---
 [!] Could not find the key byte. Ensure there is at least one
     encrypted PDF file (.pdf.ENCRT) in the directory.
```

---

## 📜 License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
