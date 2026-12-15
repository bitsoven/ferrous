// Presentation helpers shared by the Blocked services page and the Clients picker.

const CATEGORY_ICONS = {
  social: 'chat',
  messaging: 'chat',
  chat: 'chat',
  communication: 'chat',
  video: 'play',
  streaming: 'play',
  entertainment: 'play',
  music: 'music',
  audio: 'music',
  podcast: 'music',
  gaming: 'gamepad',
  games: 'gamepad',
  game: 'gamepad',
  shopping: 'cart',
  commerce: 'cart',
  ads: 'ban',
  advertising: 'ban',
  adult: 'ban',
  tracking: 'search',
  analytics: 'activity',
  malware: 'shield',
  security: 'shield',
  news: 'globe',
  cloud: 'database',
  storage: 'database',
  work: 'server',
  productivity: 'server',
  other: 'layers',
};

export function categoryLabel(category) {
  const c = String(category ?? '').trim();
  if (!c) return 'Other';
  return c.charAt(0).toUpperCase() + c.slice(1);
}

export function categoryIcon(category) {
  return CATEGORY_ICONS[String(category ?? '').trim().toLowerCase()] ?? 'globe';
}

// Stable per-category colour: the same category always lands on the same tone-N class.
export function categoryTone(category) {
  let hash = 0;
  for (const ch of String(category ?? '').trim().toLowerCase()) {
    hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  }
  return `tone-${hash % 6}`;
}

export function monogram(name) {
  const words = String(name ?? '').trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return '?';
  if (words.length === 1) return words[0].charAt(0).toUpperCase();
  return (words[0].charAt(0) + words[1].charAt(0)).toUpperCase();
}
