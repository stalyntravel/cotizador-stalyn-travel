
const express = require('express');
const path = require('path');
const ws = require('ws');
const { createClient } = require('@supabase/supabase-js');

const app = express();

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const {
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  PORT = 3000
} = process.env;

const configured = Boolean(
  SUPABASE_URL &&
  SUPABASE_ANON_KEY &&
  SUPABASE_SERVICE_ROLE_KEY
);

const adminClient = configured
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: {
        autoRefreshToken: false,
        persistSession: false
      },
      realtime: {
        transport: ws
      }
    })
  : null;

app.get('/api/config', (_req, res) => {
  res.json({
    configured: Boolean(SUPABASE_URL && SUPABASE_ANON_KEY),
    supabaseUrl: SUPABASE_URL || '',
    supabaseAnonKey: SUPABASE_ANON_KEY || ''
  });
});

async function requireAdmin(req, res, next) {
  try {
    if (!configured) {
      return res.status(503).json({
        error: 'El servidor no está configurado correctamente con Supabase.'
      });
    }

    const token = (req.headers.authorization || '')
      .replace(/^Bearer\s+/i, '')
      .trim();

    if (!token) {
      return res.status(401).json({
        error: 'No se recibió el token de sesión.'
      });
    }

    const { data: authData, error: authError } =
      await adminClient.auth.getUser(token);

    if (authError || !authData?.user) {
      console.error('Error validando sesión:', authError?.message);

      return res.status(401).json({
        error: 'No se pudo validar la sesión. Vuelve a iniciar sesión.'
      });
    }

    const user = authData.user;

    const { data: profile, error: profileError } =
      await adminClient
        .from('profiles')
        .select('role, full_name')
        .eq('id', user.id)
        .maybeSingle();

    if (profileError) {
      console.error('Error consultando perfil:', profileError.message);

      return res.status(500).json({
        error: 'No se pudo consultar el perfil del administrador: ' +
          profileError.message
      });
    }

    if (!profile) {
      return res.status(403).json({
        error: 'La cuenta inició sesión, pero no tiene un perfil registrado en profiles.'
      });
    }

    if (profile.role !== 'admin') {
      console.error('Rol rechazado:', profile.role);

      return res.status(403).json({
        error: 'El perfil existe, pero su rol no es admin. Rol encontrado: ' +
          String(profile.role)
      });
    }

    req.adminUser = user;
    req.adminProfile = profile;

    next();

  } catch (err) {
    console.error('Error en requireAdmin:', err.message);

    return res.status(500).json({
      error: 'Error interno al verificar permisos: ' + err.message
    });
  }
}

app.post('/api/admin/users', requireAdmin, async (req, res) => {
  try {
    const { email, password, full_name } = req.body || {};

    if (!email || !password || !full_name) {
      return res.status(400).json({
        error: 'Completa nombre, correo y contraseña temporal.'
      });
    }

    if (String(password).length < 10) {
      return res.status(400).json({
        error: 'La contraseña debe tener al menos 10 caracteres.'
      });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const normalizedName = String(full_name).trim();

    const { data, error } = await adminClient.auth.admin.createUser({
      email: normalizedEmail,
      password: String(password),
      email_confirm: true,
      user_metadata: {
        full_name: normalizedName
      }
    });

    if (error) {
      return res.status(400).json({
        error: 'No se pudo crear la cuenta: ' + error.message
      });
    }

    const { error: profileError } = await adminClient
      .from('profiles')
      .upsert({
        id: data.user.id,
        full_name: normalizedName,
        role: 'seller'
      });

    if (profileError) {
      console.error('Error guardando perfil de vendedor:', profileError.message);

      return res.status(500).json({
        error: 'La cuenta fue creada, pero no se pudo guardar su perfil: ' +
          profileError.message,
        userCreated: true
      });
    }

    return res.status(201).json({
      message: 'Vendedor creado correctamente.',
      user: {
        id: data.user.id,
        email: data.user.email,
        full_name: normalizedName,
        role: 'seller'
      }
    });

  } catch (err) {
    console.error('Error creando vendedor:', err.message);

    return res.status(500).json({
      error: 'Error interno al crear vendedor: ' + err.message
    });
  }
});

app.get('/health', (_req, res) => {
  res.json({
    ok: true,
    configured
  });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Cotizador STALYN TRAVEL escuchando en ${PORT}`);
});
