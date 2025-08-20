# OTP Firebase Backend

## Setup

1. Install dependencies:
   ```
   npm install
   ```

2. Set up Firebase Admin SDK credentials:
   - Use `GOOGLE_APPLICATION_CREDENTIALS` env variable, or
   - Place `serviceAccountKey.json` in the root and update `index.js`.

## Endpoints

- `POST /send-otp`  
  Body: `{ "phone": "+911234567890" }`  
  (Demo: returns OTP in response)

- `POST /verify-otp`  
  Body: `{ "phone": "+911234567890", "otp": "123456" }`  
  Returns: `{ "success": true, "token": "<firebase-custom-token>" }`

## Usage

Use the returned token with Firebase client SDK:
```js
firebase.auth().signInWithCustomToken(token)
```
