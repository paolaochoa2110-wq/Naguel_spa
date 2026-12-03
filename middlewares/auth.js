const jwt = require('jsonwebtoken');

// 1. Verifica que el usuario envíe un JWT válido en Authorization: Bearer <token>
function verificarBrazalete(req, res, next) {
  const encabezado = req.headers['authorization'];
  if (!encabezado || !/^Bearer\s+/i.test(encabezado)) {
    return res.status(401).json({ mensaje: 'No se proporcionó el token de autenticación.' });
  }

  const token = encabezado.replace(/^Bearer\s+/i, '').trim();
  if (!token) {
    return res.status(401).json({ mensaje: 'No se proporcionó el token de autenticación.' });
  }

  if (!process.env.JWT_SECRET) {
    return res.status(500).json({ mensaje: 'Configuración de autenticación incompleta en el servidor.' });
  }

  try {
    const datosUsuario = jwt.verify(token, process.env.JWT_SECRET);
    req.user = datosUsuario; // { id, roleId, role, iat, exp }
    return next();
  } catch (error) {
    return res.status(401).json({ mensaje: 'El token es inválido o ha expirado.' });
  }
}

// 2. Verifica que el rol del usuario esté dentro de los permitidos
function permitirRoles(...rolesPermitidos) {
  const permitidosNormalizados = rolesPermitidos.map((r) => String(r).toLowerCase());

  return (req, res, next) => {
    if (!req.user || !req.user.role) {
      return res.status(401).json({ mensaje: 'Usuario no autenticado.' });
    }

    const rolUsuario = String(req.user.role).toLowerCase();
    if (!permitidosNormalizados.includes(rolUsuario)) {
      return res.status(403).json({
        mensaje: 'No tienes permisos para acceder a este recurso.'
      });
    }

    return next();
  };
}

module.exports = { verificarBrazalete, permitirRoles };