const express = require('express');
const pool = require('../db');
const { verificarBrazalete, permitirRoles } = require('../middlewares/auth');

const router = express.Router();

// VER CITAS: admin, receptionist y specialist
router.get(
  '/',
  verificarBrazalete,
  permitirRoles('admin', 'receptionist', 'specialist'),
  async (req, res) => {
    try {
      const rolUsuario = String(req.user.role || '').toLowerCase();

      // Si es especialista, solo ve sus citas asignadas
      if (rolUsuario === 'specialist') {
        const misCitas = await pool.query(
          'SELECT * FROM appointments WHERE employee_id = $1',
          [req.user.id]
        );
        return res.json(misCitas.rows);
      }

      // Si es admin o recepcionista, ve todas las citas
      const todasLasCitas = await pool.query('SELECT * FROM appointments');
      return res.json(todasLasCitas.rows);
    } catch (error) {
      return res.status(500).json({ error: error.message });
    }
  }
);

// CREAR CITA: solo admin y receptionist
router.post(
  '/',
  verificarBrazalete,
  permitirRoles('admin', 'receptionist'),
  async (req, res) => {
    const { client_id, employee_id, appointment_datetime, location, notes } = req.body;

    if (!client_id || !employee_id || !appointment_datetime) {
      return res.status(400).json({
        mensaje: 'Faltan datos obligatorios: client_id, employee_id y appointment_datetime.'
      });
    }

    try {
      const nuevaCita = await pool.query(
        `INSERT INTO appointments (client_id, employee_id, appointment_datetime, location, notes)
         VALUES ($1, $2, $3, $4, $5) RETURNING *`,
        [client_id, employee_id, appointment_datetime, location, notes]
      );

      return res.status(201).json(nuevaCita.rows[0]);
    } catch (error) {
      return res.status(500).json({ error: error.message });
    }
  }
);

module.exports = router;