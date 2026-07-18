import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import QRCode from 'qrcode';

const PORT = 3000;
const app = express();
app.use(express.json());
app.use(express.static('public'));

const KEYS_DIR = './keys';
const KEYS_FILE = path.join(KEYS_DIR, 'university_keys.json');
const DB_DIR = './db';
const DB_FILE = path.join(DB_DIR, 'certificates.json');

// Ensure directories exist
fs.mkdirSync(KEYS_DIR, { recursive: true });
fs.mkdirSync(DB_DIR, { recursive: true });

// Initialize DB if not present
if (!fs.existsSync(DB_FILE)) {
  fs.writeFileSync(DB_FILE, JSON.stringify({}));
}

let universityKeys = null;

// Generate ML-DSA keypair for the University
function generateUniversityKeys() {
  console.log('Generating fresh ML-DSA-65 university keys...');
  const keys = ml_dsa65.keygen();
  const data = {
    publicKey: Buffer.from(keys.publicKey).toString('hex'),
    secretKey: Buffer.from(keys.secretKey).toString('hex'),
    generatedAt: new Date().toISOString()
  };
  fs.writeFileSync(KEYS_FILE, JSON.stringify(data, null, 2));
  universityKeys = {
    publicKey: keys.publicKey,
    secretKey: keys.secretKey
  };
  console.log('University ML-DSA keys generated and stored.');
}

// Load ML-DSA keypair
function loadUniversityKeys() {
  if (fs.existsSync(KEYS_FILE)) {
    try {
      const data = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8'));
      universityKeys = {
        publicKey: Uint8Array.from(Buffer.from(data.publicKey, 'hex')),
        secretKey: Uint8Array.from(Buffer.from(data.secretKey, 'hex'))
      };
      console.log('University ML-DSA keys loaded successfully.');
    } catch (e) {
      console.error('Failed to load university keys, regenerating...', e);
      generateUniversityKeys();
    }
  } else {
    generateUniversityKeys();
  }
}

loadUniversityKeys();

// Helper to compute SHA-256 fingerprint of a public key
function getFingerprint(publicKeyHex) {
  return crypto.createHash('sha256').update(Buffer.from(publicKeyHex, 'hex')).digest('hex');
}

// GET: Current University Public Key Details
app.get('/api/keys', (req, res) => {
  try {
    const pubKeyHex = Buffer.from(universityKeys.publicKey).toString('hex');
    res.json({
      success: true,
      publicKey: pubKeyHex,
      fingerprint: getFingerprint(pubKeyHex),
      algorithm: 'ML-DSA-65'
    });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST: Rotate University ML-DSA Keys
app.post('/api/keys/rotate', (req, res) => {
  try {
    generateUniversityKeys();
    const pubKeyHex = Buffer.from(universityKeys.publicKey).toString('hex');
    res.json({
      success: true,
      publicKey: pubKeyHex,
      fingerprint: getFingerprint(pubKeyHex),
      algorithm: 'ML-DSA-65'
    });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// GET: Retrieve certificate from DB by Certificate ID
app.get('/api/certificate/:id', (req, res) => {
  try {
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const cert = db[req.params.id.toUpperCase()];
    if (!cert) {
      return res.status(404).json({ success: false, error: 'Certificate not found in database.' });
    }
    res.json({ success: true, certificate: cert });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST: Issue Certificate
app.post('/api/issue', async (req, res) => {
  try {
    const { name, registerNumber, degree, cgpa, graduationYear, encryptData } = req.body;

    if (!name || !registerNumber || !degree || !cgpa || !graduationYear) {
      return res.status(400).json({ success: false, error: 'All certificate fields are required.' });
    }

    const certificateId = `QSC-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const issueDate = new Date().toISOString();
    const issuer = "State Quantum University";

    const studentData = {
      name,
      registerNumber,
      degree,
      cgpa,
      graduationYear
    };

    // 1. Core verification payload: elements representing the credential
    const payloadToSign = JSON.stringify({
      certificateId,
      issuer,
      issueDate,
      studentData
    });

    // 2. Hash payload (SHA-256) and sign with ML-DSA-65 Private Key
    const payloadHash = crypto.createHash('sha256').update(payloadToSign).digest('hex');
    const msgBytes = new TextEncoder().encode(payloadToSign);
    const signatureBytes = ml_dsa65.sign(universityKeys.secretKey, msgBytes);
    const signatureHex = Buffer.from(signatureBytes).toString('hex');
    const issuerPublicKeyHex = Buffer.from(universityKeys.publicKey).toString('hex');

    // 3. Assemble certificate object
    let certObject = {
      version: "1.0.0",
      certificateId,
      issuer,
      issueDate,
      isEncrypted: !!encryptData,
      signature: signatureHex,
      issuerPublicKey: issuerPublicKeyHex,
      algorithm: {
        hash: 'SHA-256',
        signature: 'ML-DSA-65'
      }
    };

    let decryptionKeyHex = null;

    if (encryptData) {
      // Step A: Generate receiver ML-KEM-768 keys
      const kemKeys = ml_kem768.keygen();
      decryptionKeyHex = Buffer.from(kemKeys.secretKey).toString('hex');

      // Step B: Encapsulate shared secret using receiver's public key
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemKeys.publicKey);

      // Step C: Encrypt studentData with AES-256-GCM using the 32-byte shared secret
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(sharedSecret), iv);
      let ciphertext = cipher.update(JSON.stringify(studentData), 'utf8', 'hex');
      ciphertext += cipher.final('hex');
      const tag = cipher.getAuthTag().toString('hex');

      // Step D: Embed encryption structures
      certObject.encryptedData = {
        ciphertext,
        iv: iv.toString('hex'),
        tag,
        kemCipherText: Buffer.from(cipherText).toString('hex'),
        kemPublicKey: Buffer.from(kemKeys.publicKey).toString('hex')
      };

      certObject.algorithm.keyExchange = 'ML-KEM-768';
      certObject.algorithm.encryption = 'AES-256-GCM';
    } else {
      // Plain storage
      certObject.studentData = studentData;
    }

    // Save to Database
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    db[certificateId] = certObject;
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));

    // Generate Verification QR Code
    const verifyUrl = `http://localhost:${PORT}/?verifyId=${certificateId}`;
    const qrCodeDataUrl = await QRCode.toDataURL(verifyUrl, {
      color: {
        dark: '#00f2fe', // neon teal
        light: '#0d0f17' // deep navy bg
      },
      width: 250,
      margin: 1
    });

    res.json({
      success: true,
      certificate: certObject,
      qrCode: qrCodeDataUrl,
      decryptionKey: decryptionKeyHex,
      serializedPayload: payloadToSign,
      sha256Hash: payloadHash
    });

  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// POST: Verify Certificate
app.post('/api/verify', (req, res) => {
  try {
    const { certificate, decryptionKey } = req.body;

    if (!certificate) {
      return res.status(400).json({ success: false, error: 'Certificate data is required.' });
    }

    let studentData = null;

    // 1. Decrypt if encrypted
    if (certificate.isEncrypted) {
      if (!decryptionKey) {
        return res.json({
          success: true,
          isValid: false,
          error: 'DECRYPTION_KEY_REQUIRED',
          message: 'This certificate data is encrypted using post-quantum ML-KEM. Please provide the ML-KEM Private Decryption Key.'
        });
      }

      try {
        const secretKeyBytes = Uint8Array.from(Buffer.from(decryptionKey.trim(), 'hex'));
        const cipherTextBytes = Uint8Array.from(Buffer.from(certificate.encryptedData.kemCipherText, 'hex'));
        
        // Decapsulate KEM key
        const sharedSecret = ml_kem768.decapsulate(cipherTextBytes, secretKeyBytes);

        // Decrypt AES payload
        const iv = Buffer.from(certificate.encryptedData.iv, 'hex');
        const tag = Buffer.from(certificate.encryptedData.tag, 'hex');
        const ciphertext = certificate.encryptedData.ciphertext;

        const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(sharedSecret), iv);
        decipher.setAuthTag(tag);
        let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
        decrypted += decipher.final('utf8');

        studentData = JSON.parse(decrypted);
      } catch (e) {
        return res.json({
          success: true,
          isValid: false,
          error: 'DECRYPTION_FAILED',
          message: 'Post-Quantum key decapsulation or AES decryption failed. The decryption key may be incorrect or corrupted.'
        });
      }
    } else {
      studentData = certificate.studentData;
    }

    if (!studentData) {
      return res.json({
        success: true,
        isValid: false,
        error: 'INVALID_FORMAT',
        message: 'The certificate format is invalid: Student data is missing.'
      });
    }

    // 2. Re-create the verification payload string
    const payloadToVerify = JSON.stringify({
      certificateId: certificate.certificateId,
      issuer: certificate.issuer,
      issueDate: certificate.issueDate,
      studentData
    });

    const payloadHash = crypto.createHash('sha256').update(payloadToVerify).digest('hex');

    // 3. Verify ML-DSA signature
    let isSignatureValid = false;
    try {
      const pubKeyBytes = Uint8Array.from(Buffer.from(certificate.issuerPublicKey, 'hex'));
      const sigBytes = Uint8Array.from(Buffer.from(certificate.signature, 'hex'));
      const msgBytes = new TextEncoder().encode(payloadToVerify);

      isSignatureValid = ml_dsa65.verify(pubKeyBytes, msgBytes, sigBytes);
    } catch (e) {
      isSignatureValid = false;
    }

    if (isSignatureValid) {
      res.json({
        success: true,
        isValid: true,
        certificateId: certificate.certificateId,
        issuer: certificate.issuer,
        issueDate: certificate.issueDate,
        studentData,
        isEncrypted: certificate.isEncrypted,
        sha256Hash: payloadHash
      });
    } else {
      res.json({
        success: true,
        isValid: false,
        error: 'SIGNATURE_INVALID',
        message: 'Quantum-Safe digital signature verification failed. The certificate content has been altered or tampered with, or it was signed with an unrecognized institution key.'
      });
    }

  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

app.listen(PORT, () => {
  console.log(`Quantum-Safe Certificate Platform listening at http://localhost:${PORT}`);
});
