// Web Crypto (crypto.subtle + getRandomValues) for Hermes MUST be installed before the shared vault /
// release-kit code loads; keyVault.js and releaseKit.js fail closed without it.
import { install } from 'react-native-quick-crypto';
install();
import { registerRootComponent } from 'expo';
import App from './src/App.tsx';

registerRootComponent(App);
