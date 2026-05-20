// Static blocklist shipped with the extension; no remote fetch.
const RULES = [
  {id: 1, priority: 1, action: {type: 'block'}, condition: {urlFilter: '||ads.example.com^'}},
  {id: 2, priority: 1, action: {type: 'block'}, condition: {urlFilter: '||tracker.example.org^'}},
];
chrome.declarativeNetRequest.updateDynamicRules({
  addRules: RULES,
  removeRuleIds: [1, 2],
});
