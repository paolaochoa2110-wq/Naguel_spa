const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('../db');
const { verificarBrazalete, permitirRoles } = require('../middlewares/auth');

const router = express.Router();

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validarRegistroBody(body) {
  if (!body || typeof body !== 'object') {
    return { error: 'El cuerpo de la petición es obligario.' };
  }

  const { role_id, first_name, last_name, email, password, phone } = body;

  const roleIdNum = Number(role_id);
  if (!Number.isInteger(roleIdNum) || roleIdNum <= 0) {
    return { error: 'role_id debe ser un número entero positivo válido.' };
  }

  const firstName = typeof first_name === 'string' ? first_name.trim() : '';
  const lastName = typeof last_name === 'string' ? last_name.trim() : '';
  const emailNorm = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const passStr = typeof password === 'string' ? password : '';
  const phoneNorm = phone !== undefined && phone !== null ? String(phone).trim() : null;

  if (!firstName || !lastName || !emailNorm || !passStr) {
    return {
      error: 'Faltan campos obligatorios: role_id, first_name, last_name, email y password.'
    };
  }

  if (firstName.length > 25 || lastName.length > 25) {
    return { error: 'first_name y last_name no pueden superar los 25 caracteres.' };
  }

  if (!EMAIL_REGEX.test(emailNorm) || emailNorm.length > 50) {
    return { error: 'El correo electrónico no es válido o supera los 50 caracteres.' };
  }

  if (passStr.length < 6) {
    return { error: 'La contraseña debe tener al menos 6 caracteres.' };
  }

  if (phoneNorm && phoneNorm.length > 20) {
    return { error: 'El teléfono no puede superar los 20 caracteres.' };
  }

  return {
    data: {
      roleId: roleIdNum,
      firstName,
      lastName,
      email: emailNorm,
      password: passStr,
      phone: phoneNorm || null
    }
  };
}

// PUERTA 1: Registro de usuarios (solo administradores autenticados)
router.post('/register', verificarBrazalete, permitirRoles('admin'), async (req, res) => {
  const validacion = validarRegistroBody(req.body);
  if (validacion.error) {
    return res.status(400).json({ mensaje: validacion.error });
  }

  const { roleId, firstName, lastName, email, password, phone } = validacion.data;

  try {
    const rolRes = await pool.query('SELECT id, name FROM roles WHERE id = $1', [roleId]);
    if (rolRes.rows.length === 0) {
      return res.status(400).json({ mensaje: 'El role_id especificado no existe.' });
    }

    const existeRes = await pool.query(
      'SELECT id FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
      [email]
    );
    if (existeRes.rows.length > 0) {
      return res.status(409).json({ mensaje: 'El correo ya está registrado.' });
    }

    const claveDisfrazada = await bcrypt.hash(password, 10);

    const resultado = await pool.query(
      `INSERT INTO users (role_id, first_name, last_name, email, password, phone)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, role_id, first_name, last_name, email, phone, status, created_at`,
      [roleId, firstName, lastName, email, claveDisfrazada, phone]
    );

    return res.status(201).json({
      mensaje: '¡Usuario creado con éxito!',
      usuario: resultado.rows[0]
    });
  } catch (error) {
    console.error('Error en /register:', error);
    return res.status(500).json({ error: error.message });
  }
});

// PUERTA 2: Login
router.post('/login', async (req, res) => {
  const { email, password } = req.body || {};

  const emailNorm = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const passStr = typeof password === 'string' ? password : '';

  if (!emailNorm || !passStr) {
    return res.status(400).json({ mensaje: 'Debes proporcionar correo y contraseña.' });
  }

  try {
    const resultado = await pool.query(
      `SELECT u.id, u.role_id, u.first_name, u.last_name, u.email, u.password, u.status,
              r.name AS role_name
       FROM users u
       LEFT JOIN roles r ON r.id = u.role_id
       WHERE LOWER(u.email) = LOWER($1)
       LIMIT 1`,
      [emailNorm]
    );

    const usuario = resultado.rows[0];
    if (!usuario) {
      return res.status(401).json({ mensaje: 'Correo o contraseña incorrectos' });
    }

    const claveCorrecta = await bcrypt.compare(passStr, usuario.password);
    if (!claveCorrecta) {
      return res.status(401).json({ mensaje: 'Correo o contraseña incorrectos' });
    }

    if (usuario.status !== 'active') {
      return res.status(403).json({ mensaje: 'La cuenta de usuario no está activa.' });
    }

    const nombreRol = usuario.role_name || usuario.role_id;

    const token = jwt.sign(
      { id: usuario.id, roleId: usuario.role_id, role: nombreRol },
      process.env.JWT_SECRET,
      { expiresIn: '8h' }
    );

    return res.json({
      mensaje: `¡Bienvenido/a ${usuario.first_name}!`,
      rol: nombreRol,
      usuario: {
        id: usuario.id,
        roleId: usuario.role_id,
        firstName: usuario.first_name,
        lastName: usuario.last_name,
        email: usuario.email,
        role: nombreRol,
        status: usuario.status
      },
      token
    });
  } catch (error) {
    console.error('Error en /login:', error);
    return res.status(500).json({ error: error.message });
  }
});

// Perfil del usuario autenticado
router.get('/me', verificarBrazalete, async (req, res) => {
  try {
    const resultado = await pool.query(
      `SELECT u.id, u.role_id, u.first_name, u.last_name, u.email, u.phone, u.status, u.created_at,
              r.name AS role_name
       FROM users u
       LEFT JOIN roles r ON r.id = u.role_id
       WHERE u.id = $1
       LIMIT 1`,
      [req.user.id]
    );

    const usuario = resultado.rows[0];
    if (!usuario) {
      return res.status(404).json({ mensaje: 'Usuario no encontrado.' });
    }

    if (usuario.status !== 'active') {
      return res.status(403).json({ mensaje: 'La cuenta de usuario no está activa.' });
    }

    return res.json({ usuario });
  } catch (error) {
    console.error('Error en /me:', error);
    return res.status(500).json({ error: error.message });
  }
});

module.exports = router;
