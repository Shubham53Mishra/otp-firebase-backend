/**
 * How to connect Firebase Admin SDK:
 * 
 * 1. Go to Firebase Console > Project Settings > Service Accounts.
 * 2. Click "Generate new private key" and download the JSON file.
 * 3. Place the downloaded file in your project root as serviceAccountKey.json.
 * 4. Set the environment variable GOOGLE_APPLICATION_CREDENTIALS to the path of this file.
 *    - Example: In .env file, add:
 *        GOOGLE_APPLICATION_CREDENTIALS=./serviceAccountKey.json
 * 5. The backend will automatically use these credentials to connect to Firebase.
 * 
 * No changes needed in code if you follow these steps.
 */

/**
 * How this backend works:
 * 
 * 1. Client calls POST /send-otp with { phone: "+911234567890" }
 *    - Backend generates OTP, stores it, and (in production) sends it via SMS.
 * 
 * 2. Client receives OTP via SMS and calls POST /verify-otp with { phone, otp }
 *    - Backend verifies OTP and, if valid, issues a Firebase custom token.
 * 
 * 3. Client uses the returned token with Firebase client SDK:
 *      firebase.auth().signInWithCustomToken(token)
 *    - This signs the user in securely using Firebase Authentication.
 * 
 * Notes:
 * - You must provide Firebase Admin SDK credentials (see .env and serviceAccountKey.json).
 * - Integrate a real SMS provider in place of the TODO in /send-otp.
 * - For production, use Redis or another persistent store for OTPs.
 */

/**
 * How to test if the backend is working:
 * 
 * 1. Start the server:
 *      npm start
 * 
 * 2. Send OTP:
 *      curl -X POST http://localhost:3000/send-otp -H "Content-Type: application/json" -d '{"phone":"+911234567890"}'
 *    - You should get: { "success": true, "message": "OTP sent successfully." }
 *    - (In production, check your SMS provider for the OTP.)
 * 
 * 3. Verify OTP:
 *      curl -X POST http://localhost:3000/verify-otp -H "Content-Type: application/json" -d '{"phone":"+911234567890","otp":"<your_otp>"}'
 *    - If OTP is correct, you get: { "success": true, "token": "<firebase_custom_token>" }
 * 
 * 4. Use the token in your Firebase client app:
 *      firebase.auth().signInWithCustomToken(token)
 * 
 * You can also use Postman to send POST requests to /send-otp and /verify-otp.
 */

import express from 'express';
import admin from 'firebase-admin';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import fs from 'fs';

// Initialize Firebase Admin SDK
let credential;
if (process.env.GOOGLE_APPLICATION_CREDENTIALS && fs.existsSync(process.env.GOOGLE_APPLICATION_CREDENTIALS)) {
  credential = admin.credential.applicationDefault();
} else if (fs.existsSync('./serviceAccountKey.json')) {
  credential = admin.credential.cert('./serviceAccountKey.json');
} else {
  console.warn('Firebase Admin SDK credentials not found. Set GOOGLE_APPLICATION_CREDENTIALS or place serviceAccountKey.json in project root.');
}
admin.initializeApp({ credential });

// Use helmet for security headers
const app = express();
app.use(helmet());
app.use(express.json());

// Rate limiter for OTP endpoints
const otpLimiter = rateLimit({
  windowMs: 2 * 60 * 1000, // 2 minutes
  max: 5, // limit each IP to 5 requests per windowMs
  message: { success: false, message: 'Too many requests, please try again later.' }
});

// Secure OTP store (use Redis in production)
const otpStore = new Map(); // { phone: { otp, expiresAt } }
const OTP_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes

// Endpoint to send OTP (production: do NOT return OTP)
app.post('/send-otp', otpLimiter, (req, res) => {
  const { phone } = req.body;
  if (!phone || typeof phone !== 'string' || !phone.match(/^\+\d{10,15}$/)) {
    return res.status(400).json({ success: false, message: 'Invalid phone number format.' });
  }
  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = Date.now() + OTP_EXPIRY_MS;
  otpStore.set(phone, { otp, expiresAt });
  // TODO: Integrate SMS provider here to send OTP to user
  res.json({ success: true, message: 'OTP sent successfully.' });
});

// Endpoint to verify OTP and issue Firebase custom token
app.post('/verify-otp', async (req, res) => {
  const { phone, otp } = req.body;
  if (!phone || typeof phone !== 'string' || !otp || typeof otp !== 'string') {
    return res.status(400).json({ success: false, message: 'Phone and OTP are required.' });
  }
  const record = otpStore.get(phone);
  if (!record || record.otp !== otp || Date.now() > record.expiresAt) {
    return res.status(401).json({ success: false, message: 'Invalid or expired OTP.' });
  }
  try {
    const uid = `phone_${phone}`;
    // Ensure user exists in Firebase
    try {
      await admin.auth().getUser(uid);
    } catch {
      await admin.auth().createUser({ uid, phoneNumber: phone });
    }
    const customToken = await admin.auth().createCustomToken(uid);
    otpStore.delete(phone); // Remove OTP after use
    res.json({ success: true, token: customToken });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});