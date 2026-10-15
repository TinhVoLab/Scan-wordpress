// Firebase Web config is a public identifier, not a secret: access is enforced by
// the backend verifying the ID token and checking the user allowlist.
import { initializeApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut } from 'firebase/auth';
import { initializeAppCheck, ReCaptchaV3Provider, getToken } from 'firebase/app-check';

const firebaseConfig = {
  apiKey: 'AIzaSyDZkh-GDeVHOivtDFObTSBLBXTPhAXhSS8',
  authDomain: 'xd-audit.firebaseapp.com',
  projectId: 'xd-audit',
  storageBucket: 'xd-audit.firebasestorage.app',
  messagingSenderId: '131417927760',
  appId: '1:131417927760:web:6b5f7b7c923039b2dd6155',
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

// App Check proves anonymous scan requests come from this web app (reCAPTCHA v3, invisible).
// Enabled once VITE_RECAPTCHA_SITE_KEY is configured; the backend enforces it via APP_CHECK_REQUIRED.
const siteKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY;
const appCheck = siteKey
  ? initializeAppCheck(app, { provider: new ReCaptchaV3Provider(siteKey), isTokenAutoRefreshEnabled: true })
  : null;

export const getAppCheckToken = async () => (appCheck ? (await getToken(appCheck)).token : '');

export const login = async () => (await signInWithPopup(auth, new GoogleAuthProvider())).user;

export const logout = () => signOut(auth);

export const getIdToken = async () => {
  await auth.authStateReady();
  return auth.currentUser ? auth.currentUser.getIdToken() : '';
};
