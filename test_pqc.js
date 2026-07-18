import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import crypto from 'node:crypto';

console.log('Testing Post-Quantum Cryptography Modules...\n');

// 1. Test ML-DSA-65
try {
  console.log('--- Testing ML-DSA-65 ---');
  const dsaKeys = ml_dsa65.keygen();
  console.log('ML-DSA keys generated successfully!');
  console.log('Public Key length:', dsaKeys.publicKey.length, 'bytes');
  console.log('Secret Key length:', dsaKeys.secretKey.length, 'bytes');

  const message = new TextEncoder().encode('Quantum-Safe Academic Certificate verification');
  const signature = ml_dsa65.sign(dsaKeys.secretKey, message);
  console.log('Signature generated successfully!');
  console.log('Signature length:', signature.length, 'bytes');

  const isValid = ml_dsa65.verify(dsaKeys.publicKey, message, signature);
  console.log('Signature Verification Result:', isValid ? 'SUCCESS' : 'FAILED');

  // Verify failure on altered message
  const alteredMessage = new TextEncoder().encode('Quantum-Safe Academic Certificate verification!');
  const isAlteredValid = ml_dsa65.verify(dsaKeys.publicKey, alteredMessage, signature);
  console.log('Signature Verification on Altered Message:', isAlteredValid ? 'VALID (FAILED)' : 'INVALID (SUCCESS)');
} catch (e) {
  console.error('ML-DSA Test failed:', e);
}

console.log('\n');

// 2. Test ML-KEM-768 & AES-256-GCM
try {
  console.log('--- Testing ML-KEM-768 & AES-256-GCM ---');
  const kemKeys = ml_kem768.keygen();
  console.log('ML-KEM keys generated successfully!');
  console.log('Public Key length:', kemKeys.publicKey.length, 'bytes');
  console.log('Secret Key length:', kemKeys.secretKey.length, 'bytes');

  // Sender encapsulates shared secret using receiver's public key
  const { cipherText, sharedSecret: senderSecret } = ml_kem768.encapsulate(kemKeys.publicKey);
  console.log('Key Encapsulation successful!');
  console.log('CipherText length:', cipherText.length, 'bytes');
  console.log('Shared Secret length:', senderSecret.length, 'bytes');

  // Receiver decapsulates shared secret using their secret key
  const receiverSecret = ml_kem768.decapsulate(cipherText, kemKeys.secretKey);
  console.log('Key Decapsulation successful!');
  
  const secretsMatch = Buffer.from(senderSecret).equals(Buffer.from(receiverSecret));
  console.log('Secrets match:', secretsMatch ? 'YES' : 'NO');

  // Test AES-256-GCM Encryption with the Shared Secret
  const secretKey = Buffer.from(senderSecret); // 32 bytes
  const plainText = JSON.stringify({ name: 'Isha Rana', cgpa: '9.1', degree: 'B.Tech AI & ML' });
  
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', secretKey, iv);
  let encrypted = cipher.update(plainText, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag().toString('hex');

  console.log('Symmetric Encryption (AES-GCM) successful!');
  console.log('Encrypted Payload:', encrypted);

  // Decryption
  const decryptKey = Buffer.from(receiverSecret);
  const decipher = crypto.createDecipheriv('aes-256-gcm', decryptKey, iv);
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');

  console.log('Symmetric Decryption (AES-GCM) successful!');
  console.log('Decrypted Plaintext:', decrypted);
  console.log('Decryption matches original:', plainText === decrypted ? 'YES' : 'NO');
} catch (e) {
  console.error('ML-KEM / AES-GCM Test failed:', e);
}
