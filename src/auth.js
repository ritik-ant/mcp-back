import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

function secret() {
  return process.env.JWT_SECRET || "dev-only-change-me";
}

export function hashPassword(password) {
  return bcrypt.hashSync(password, 10);
}

export function checkPassword(password, passwordHash) {
  return bcrypt.compareSync(password, passwordHash);
}

export function signToken(user) {
  return jwt.sign({ sub: user.id, email: user.email }, secret(), { expiresIn: "7d" });
}

export function verifyToken(token) {
  return jwt.verify(token, secret());
}
