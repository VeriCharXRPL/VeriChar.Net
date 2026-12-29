// Android 11+: declare that VeriChar opens Xaman's native signing links.
const { withAndroidManifest } = require('expo/config-plugins');

module.exports = function withXamanQueries(config) {
  return withAndroidManifest(config, (cfg) => {
    const manifest = cfg.modResults.manifest;
    if (!manifest.queries || manifest.queries.length === 0) manifest.queries = [{}];
    const exists = manifest.queries.some((q) =>
      (q.intent || []).some(
        (intent) =>
          (intent.action || []).some((a) => a.$['android:name'] === 'android.intent.action.VIEW') &&
          (intent.data || []).some((d) => d.$['android:scheme'] === 'xumm'),
      ),
    );
    if (!exists) {
      // React Native opens links with ACTION_VIEW and no BROWSABLE category.
      manifest.queries[0].intent = manifest.queries[0].intent || [];
      manifest.queries[0].intent.push({
        action: [{ $: { 'android:name': 'android.intent.action.VIEW' } }],
        data: [{ $: { 'android:scheme': 'xumm' } }],
      });
    }
    return cfg;
  });
};
