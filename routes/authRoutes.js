// routes/authRoutes.js
import { Router } from 'express';
import {
  createUser,
  loginUser,
  validateUser,
  logoutUser
} from '../controllers/authController.js';

const router = Router();

router.post('/create-user', createUser);
router.post('/login-user', loginUser);
router.get('/validate-user', validateUser);
router.post('/logout-user', logoutUser)

export default router;
