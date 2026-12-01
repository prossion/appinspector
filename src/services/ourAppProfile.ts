import type { OurAppProfile } from '../types';

const storageKey='appinspector.our-app-profile.v1';
export const defaultOurAppProfile:OurAppProfile={
  appName:'Our Flutter printing app',
  platforms:'iOS and Android',
  architecture:'Flutter application',
  printing:'Uses Apple AirPrint. Document printer discovery, connection reliability, capability detection, printer status, print-job handling, duplex support, supported models, and known failure modes here.',
  backend:'Backend converts uploaded files to PDF. Document supported inputs, upload flow, authentication, retention, retries, offline behavior, and other server-side functions here.',
  monetization:'Adapty for subscriptions and paywalls.',
  analytics:'Amplitude for product analytics. Document important events and funnels here.',
  firebase:'Firebase is used. Specify Authentication, Analytics, Crashlytics, Remote Config, Messaging, Firestore, Storage, or other enabled services.',
  constraints:'Document privacy, cost, platform, printer compatibility, backend, and release constraints here.',
  priorities:'Improve printer discovery and print success, document processing, performance, UX, monetization, and reliability.',
};
export function loadOurAppProfile():OurAppProfile{try{const saved=localStorage.getItem(storageKey);return saved?{...defaultOurAppProfile,...JSON.parse(saved)}:defaultOurAppProfile}catch{return defaultOurAppProfile}}
export function saveOurAppProfile(profile:OurAppProfile){localStorage.setItem(storageKey,JSON.stringify(profile))}
