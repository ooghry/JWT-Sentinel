// This script is injected by manifest.json
// It ensures the logic runs in the correct context
(async () => {
  const src = chrome.runtime.getURL('content.js');
  try {
    await import(src);
  } catch (e) {
    // Fallback or silence if content.js is injected differently
    // console.log('Dynamic import not supported or failed, script might be injected via tags');
  }
})();