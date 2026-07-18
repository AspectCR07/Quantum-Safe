# Quantum-Safe Secure Academic Certificate Issuance and Verification Platform

A modern, future-proof digital credential platform leveraging **Post-Quantum Cryptography (PQC)** standards to prevent certificate forgery, unauthorized tampering, and decryption attacks from quantum computers.

This project implements **ML-DSA-65** for tamper-proof digital signatures (FIPS 204) and **ML-KEM-768** paired with **AES-256-GCM** for certificate confidentiality (FIPS 203).

---

## 🌌 Threat Model & Solution

### The Threat (Shor's Algorithm)
Traditional digital signature and key exchange standards (such as **RSA**, **ECC**, and **Diffie-Hellman**) rely on the complexity of prime factorization and elliptic curve discrete logarithms. A sufficiently powerful quantum computer running Shor's Algorithm can solve these mathematical operations in polynomial time, rendering existing certificate verification systems vulnerable.

### The Solution (Lattice-Based Cryptography)
This platform implements quantum-resistant lattice-based cryptographic algorithms standard by NIST:
1. **ML-DSA-65 (Module-Lattice Digital Signature Algorithm)**: Standardized as FIPS 204. Replaces RSA/ECDSA signatures with lattice vector calculations, guaranteeing tamper-proof authenticity and non-repudiation of certificates.
2. **ML-KEM-768 (Module-Lattice Key Encapsulation Mechanism)**: Standardized as FIPS 203. Used to establish a shared symmetric secret securely under a post-quantum envelope, which is then used by **AES-256-GCM** to encrypt student transcript details during storage.

---

## 🏗️ System Architecture

```
       +-------------------------------+
       |       University Admin        |
       +---------------+---------------+
                       |
                       v
       +-------------------------------+
       |      Certificate Payload      |
       +---------------+---------------+
                       |
                       v
       +-------------------------------+
       |        SHA-256 Hashing        |
       +---------------+---------------+
                       |
                       v
       +-------------------------------+
       |   ML-DSA-65 Signature Seal    |
       +---------------+---------------+
                       |
        (Optional Encryption Toggle)
                       |
                       +-----> [ML-KEM Key Exchange + AES-GCM Encrypt]
                       |
                       v
       +-------------------------------+
       |     Certificate Database      |
       |     (Plain or Ciphertext)     |
       +---------------+---------------+
                       |
                       v
       +-------------------------------+
       |      Verification Portal      |
       +---------------+---------------+
                       |
          (If Encrypted: Decapsulate)
                       |
                       v
       +-------------------------------+
       |   Verify Signature (ML-DSA)   |
       +-------------------------------+
```

---

## ⚡ Key Features

*   **University Signature Authority**: Auto-generates an offline ML-DSA-65 signing key pair for the university. Keys can be rotated on-demand in the dashboard.
*   **Confidentiality Protection**: Toggle post-quantum encryption to hide student grades and CGPA from third-party database readers. The client downloads a personal `.key` (ML-KEM Private Decryption Key) required to view details.
*   **Tamper-Proof Verification**: Verify credentials via drag-and-drop file upload (`.qsc`) or scanning the QR code linked to the database ID.
*   **Tamper Sandbox**: Edit a certificate's raw JSON (e.g. change CGPA from `9.1` to `9.9`) and immediately see signature validation fail in a live console comparison.

---

## 🛠️ Technology Stack

*   **Backend**: Node.js, Express (ES Modules)
*   **Post-Quantum Cryptography**: `@noble/post-quantum` (JS implementations of FIPS-203 & FIPS-204)
*   **Frontend**: Vanilla HTML5, CSS3, ES6 JavaScript
*   **UI/UX**: Glassmorphism dashboard, glowing mesh animations, Orbitron styling

---

## 🚀 Setup & Installation

### Prerequisites
*   Node.js **v24+** (tested and verified on Node.js v24.11.1)

### Steps

1. **Clone the Repository**
   ```bash
   git clone https://github.com/AspectCR07/Quantum-Safe.git
   cd Quantum-Safe
   ```

2. **Install Dependencies**
   ```bash
   npm install
   ```

3. **Run Unit Verification Tests**
   Validate the cryptographic integrity of key generations, signatures, encapsulations, and AES decryptions:
   ```bash
   node test_pqc.js
   ```

4. **Launch the Platform**
   ```bash
   node server.js
   ```

5. **Access the Portal**
   Open your browser and navigate to:
   [http://localhost:3000](http://localhost:3000)

---

## 🔒 Security Recommendations

*   **Private Keys**: The university private key generated in `keys/university_keys.json` represents the certificate identity. It must be stored in secure Hardware Security Modules (HSMs) and never committed to source control.
*   **Decryption Keys**: The ML-KEM private decryption key returned during encrypted certificate creation should be kept securely by the student/employer, as it is the only key capable of decapsulating the AES session secret.
