// Общие товары и настройки. Читать может любой, менять только админ с кодом.
const crypto = require('crypto');
const hash = v => crypto.createHash('sha256').update(String(v || '')).digest();

module.exports = async (req, res) => {
  const { SUPABASE_URL, SUPABASE_SECRET_KEY, ADMIN_CODE } = process.env;
  res.setHeader('Cache-Control', 'no-store');
  if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) return res.status(500).json({ error: 'Сервер не настроен' });
  const url = `${SUPABASE_URL}/rest/v1/app_data`;
  const headers = { apikey: SUPABASE_SECRET_KEY, 'Content-Type': 'application/json' };

  try {
    if (req.method === 'GET') {
      const r = await fetch(`${url}?select=key,value`, { headers });
      if (!r.ok) throw new Error(await r.text());
      return res.status(200).json(Object.fromEntries((await r.json()).map(x => [x.key, x.value])));
    }
    if (req.method !== 'POST') return res.status(405).json({ error: 'Метод не поддерживается' });

    if (!ADMIN_CODE || ADMIN_CODE.length < 12) return res.status(500).json({ error: 'Задайте ADMIN_CODE на Vercel (от 12 символов)' });
    const b = req.body || {};
    if (!crypto.timingSafeEqual(hash(b.code), hash(ADMIN_CODE))) {
      await new Promise(r => setTimeout(r, 1000));
      return res.status(401).json({ error: 'Неверный код.' });
    }
    const rows = [];
    if (Array.isArray(b.products)) rows.push({ key: 'products', value: b.products });
    if (b.settings && typeof b.settings === 'object') rows.push({ key: 'settings', value: b.settings });
    if (rows.length) {
      const r = await fetch(`${url}?on_conflict=key`, {
        method: 'POST',
        headers: { ...headers, Prefer: 'resolution=merge-duplicates' },
        body: JSON.stringify(rows)
      });
      if (!r.ok) throw new Error(await r.text());
    }
    return res.status(200).json({ ok: true });
  } catch (e) {
    console.error(e.message);
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
};
