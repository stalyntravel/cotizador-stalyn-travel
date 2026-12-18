const express = require('express');
const path = require('path');
const ws = require('ws');
const { createClient } = require('@supabase/supabase-js');
const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const { SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, PORT = 3000 } = process.env;
const configured = Boolean(SUPABASE_URL && SUPABASE_ANON_KEY && SUPABASE_SERVICE_ROLE_KEY);
const adminClient = configured
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      realtime: {
        transport: ws
      }
    })
  : null;

app.get('/api/config', (_req, res) => {
  res.json({ configured: Boolean(SUPABASE_URL && SUPABASE_ANON_KEY), supabaseUrl: SUPABASE_URL || '', supabaseAnonKey: SUPABASE_ANON_KEY || '' });
});

async function requireAdmin(req, res, next) {
  if (!configured) return res.status(503).json({ error: 'El servidor todavía no está configurado con Supabase.' });
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Falta iniciar sesión.' });
  const { data: { user }, error: authError } = await adminClient.auth.getUser(token);
  if (authError || !user) return res.status(401).json({ error: 'Sesión no válida.' });
  const { data: profile, error } = await adminClient.from('profiles').select('role, full_name').eq('id', user.id).single();
  if (error || !profile || profile.role !== 'admin') return res.status(403).json({ error: 'Solo el administrador puede gestionar vendedores.' });
  req.adminUser = user;
  next();
}

app.post('/api/admin/users', requireAdmin, async (req, res) => {
  const { email, password, full_name } = req.body || {};
  if (!email || !password || !full_name) return res.status(400).json({ error: 'Completa nombre, correo y contraseña temporal.' });
  if (String(password).length < 10) return res.status(400).json({ error: 'La contraseña debe tener al menos 10 caracteres.' });
  const { data, error } = await adminClient.auth.admin.createUser({
    email: String(email).trim().toLowerCase(), password: String(password), email_confirm: true,
    user_metadata: { full_name: String(full_name).trim() }
  });
  if (error) return res.status(400).json({ error: error.message });
  const { error: profileError } = await adminClient.from('profiles').upsert({ id: data.user.id, full_name: String(full_name).trim(), role: 'seller' });
  if (profileError) return res.status(500).json({ error: 'Usuario creado, pero no se pudo guardar su perfil: ' + profileError.message });
  res.status(201).json({ message: 'Vendedor creado correctamente.', user: { id: data.user.id, email: data.user.email, full_name: String(full_name).trim(), role: 'seller' } });
});

app.get('/health', (_req, res) => res.json({ ok: true, configured }));
app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, '0.0.0.0', () => console.log(`Cotizador STALYN TRAVEL escuchando en ${PORT}`));
