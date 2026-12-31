// Общие товары и настройки. Читать может любой, менять только админ с кодом.
const crypto = require('crypto');
const hash = v => crypto.createHash('sha256').update(String(v || '')).digest();

// Главный администратор. Только он назначает остальных
const OWNER_EMAIL = 'danisimov1205@mail.ru', OWNER_PHONE = '+79160111205';
const isOwner = u => u.email === OWNER_EMAIL && u.phone === OWNER_PHONE;
const PERMS = ['prod', 'ord', 'cli', 'sup', 'set'];

// Кто прислал запрос: тот же пропуск, что в sync.js
function userId(token, key) {
  const [body, sign] = String(token || '').split('.');
  if (!body || !sign) return null;
  const good = crypto.createHmac('sha256', key).update(body).digest('base64url');
  if (!crypto.timingSafeEqual(hash(sign), hash(good))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.e > Date.now() ? String(p.u) : null;
  } catch (e) { return null; }
}

module.exports = async (req, res) => {
  const { SUPABASE_URL, SUPABASE_SECRET_KEY, ADMIN_CODE } = process.env;
  res.setHeader('Cache-Control', 'no-store');
  if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) return res.status(500).json({ error: 'Сервер не настроен' });
  const url = `${SUPABASE_URL}/rest/v1/app_data`;
  const headers = { apikey: SUPABASE_SECRET_KEY, 'Content-Type': 'application/json' };

  try {
    if (req.method === 'GET') {
      const r = await fetch(`${url}?select=key,value&key=not.in.(admins,costs)`, { headers });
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
    const get = async path => {
      const r = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, { headers });
      if (!r.ok) throw new Error(await r.text());
      return (await r.json())[0];
    };
    const uid = userId(b.token, SUPABASE_SECRET_KEY);
    const me = uid && await get(`users?id=eq.${encodeURIComponent(uid)}&select=*`);
    if (!me) return res.status(401).json({ error: 'Войдите в аккаунт заново' });
    const row = await get('app_data?key=eq.admins&select=value');
    const perms = isOwner(me) ? PERMS : row && row.value[uid];
    if (!perms) return res.status(403).json({ error: 'Нет прав администратора' });
    if ((b.products && !perms.includes('prod')) || (b.settings && !perms.includes('set')) || (b.costs && !perms.includes('prod'))) return res.status(403).json({ error: 'Недостаточно прав' });
    // Фото складываются в Supabase Storage, а в каталоге хранится только ссылка
    if (b.image) {
      if (!perms.includes('prod')) return res.status(403).json({ error: 'Недостаточно прав' });
      const m = /^data:image\/jpeg;base64,([A-Za-z0-9+\/=]+)$/.exec(String(b.image));
      if (!m || m[1].length > 2e6) return res.status(400).json({ error: 'Фото не подходит или слишком большое' });
      const auth = { apikey: SUPABASE_SECRET_KEY };
      if (SUPABASE_SECRET_KEY.startsWith('eyJ')) auth.Authorization = `Bearer ${SUPABASE_SECRET_KEY}`;
      const file = `${crypto.randomUUID()}.jpg`;
      const upload = () => fetch(`${SUPABASE_URL}/storage/v1/object/photos/${file}`, {
        method: 'POST', headers: { ...auth, 'Content-Type': 'image/jpeg' }, body: Buffer.from(m[1], 'base64')
      });
      let r = await upload();
      if (!r.ok) { // при первом фото хранилища ещё нет: создаём и пробуем снова
        await fetch(`${SUPABASE_URL}/storage/v1/bucket`, {
          method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: 'photos', name: 'photos', public: true })
        });
        r = await upload();
      }
      if (!r.ok) throw new Error(await r.text());
      return res.status(200).json({ url: `${SUPABASE_URL}/storage/v1/object/public/photos/${file}` });
    }
    const rows = [];
    if (Array.isArray(b.products)) rows.push({ key: 'products', value: b.products });
    if (b.settings && typeof b.settings === 'object') rows.push({ key: 'settings', value: b.settings });
    // Себестоимость лежит отдельно и наружу не отдаётся
    if (b.costs && typeof b.costs === 'object') rows.push({ key: 'costs', value: b.costs });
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
