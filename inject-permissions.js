const fs = require('fs');
const path = require('path');

const manifestPath = path.join(__dirname, 'android', 'app', 'src', 'main', 'AndroidManifest.xml');
if (!fs.existsSync(manifestPath)) {
  console.log('AndroidManifest.xml not found yet; run npx cap add android first.');
  process.exit(0);
}

let xml = fs.readFileSync(manifestPath, 'utf8');
const perms = [
  '<uses-permission android:name="android.permission.CAMERA" />',
  '<uses-permission android:name="android.permission.USE_BIOMETRIC" />',
  '<uses-permission android:name="android.permission.USE_FINGERPRINT" />',
  '<uses-feature android:name="android.hardware.camera" android:required="false" />',
  '<uses-feature android:name="android.hardware.camera.front" android:required="false" />'
];

for (const p of perms) {
  const key = p.split('"')[1];
  if (!xml.includes(key)) {
    xml = xml.replace('</manifest>', `    ${p}\n</manifest>`);
  }
}

fs.writeFileSync(manifestPath, xml, 'utf8');
console.log('Injected Camera & Biometric permissions into AndroidManifest.xml');
