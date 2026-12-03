const express = require('express');
require('dotenv').config();

if (!process.env.JWT_SECRET) {
  console.error('Error: Falta la variable de entorno JWT_SECRET.');
  process.exit(1);
}

const authRoutes = require('./routes/auth.routes');
const appointmentsRoutes = require('./routes/appointments.routes');

const app = express();
app.use(express.json()); // Para entender mensajes en formato JSON

// Manejo de JSON malformado en peticiones
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ mensaje: 'El cuerpo de la petición no es un JSON válido.' });
  }
  return next(err);
});

app.get('/', (req, res) => {
  return res.json({ ok: true, mensaje: 'API Naguel Spa activa' });
});

// Conectamos las rutas
app.use('/api/auth', authRoutes);
app.use('/api/appointments', appointmentsRoutes);

const PORT = process.env.PORT || 3000;

// Encendemos el servidor
app.listen(PORT, () => {
  console.log(`¡La casita está abierta en http://localhost:${PORT}!`);
});