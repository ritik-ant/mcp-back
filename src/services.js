import { randomUUID } from "node:crypto";
import { checkPassword, hashPassword, signToken, verifyToken } from "./auth.js";
import { load, update } from "./store.js";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function clean(value) {
  return typeof value === "string" ? value.trim() : "";
}

function requireText(value, label, min, max) {
  const text = clean(value);
  if (text.length < min || text.length > max) {
    throw new ApiError(400, `${label} must be ${min} to ${max} characters.`);
  }
  return text;
}

function requireEmail(value) {
  const email = clean(value).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 200) {
    throw new ApiError(400, "Enter a valid email address.");
  }
  return email;
}

function todayISO() {
  const now = new Date();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

function requireDate(value) {
  const date = clean(value);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    throw new ApiError(400, "Date must be YYYY-MM-DD.");
  }
  const [year, month, day] = date.split("-").map(Number);
  const parsed = new Date(year, month - 1, day);
  const real =
    parsed.getFullYear() === year && parsed.getMonth() === month - 1 && parsed.getDate() === day;
  if (!real) throw new ApiError(400, "Date must be YYYY-MM-DD.");
  if (date < todayISO()) throw new ApiError(400, "Date must be today or later.");
  return date;
}

function requireTime(value) {
  const time = clean(value);
  if (!/^\d{2}:\d{2}$/.test(time)) throw new ApiError(400, "Time must be HH:MM.");
  const [hour, minute] = time.split(":").map(Number);
  if (hour > 23 || minute > 59) throw new ApiError(400, "Time must be HH:MM.");
  return time;
}

function publicIdentity(user) {
  return { id: user.id, name: user.name, email: user.email };
}

function publicAppointment(appointment) {
  return {
    id: appointment.id,
    patientName: appointment.patientName,
    date: appointment.date,
    time: appointment.time,
    reason: appointment.reason,
  };
}

export async function signup({ name, email, password }) {
  const nextName = requireText(name, "Name", 1, 80);
  const nextEmail = requireEmail(email);
  const nextPassword = requireText(password, "Password", 6, 72);

  return update((data) => {
    if (data.users.some((user) => user.email === nextEmail)) {
      throw new ApiError(409, "An account with that email already exists.");
    }
    const user = {
      id: randomUUID(),
      name: nextName,
      email: nextEmail,
      passwordHash: hashPassword(nextPassword),
      createdAt: new Date().toISOString(),
    };
    data.users.push(user);
    return { user: publicIdentity(user) };
  });
}

export async function login({ email, password }) {
  const nextEmail = requireEmail(email);
  const nextPassword = clean(password);
  const data = load();
  const user = data.users.find((item) => item.email === nextEmail);
  if (!user || !nextPassword || !checkPassword(nextPassword, user.passwordHash)) {
    throw new ApiError(401, "Email or password is incorrect.");
  }
  return { token: signToken(user), user: publicIdentity(user) };
}

function userFromToken(token) {
  if (!token || typeof token !== "string") {
    throw new ApiError(401, "Log in first.");
  }
  try {
    const payload = verifyToken(token);
    const user = load().users.find((item) => item.id === payload.sub);
    if (!user) throw new ApiError(401, "Log in again.");
    return user;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(401, "Log in again.");
  }
}

export async function currentUser(token) {
  return { user: publicIdentity(userFromToken(token)) };
}

export async function bookAppointment({ token, patientName, date, time, reason }) {
  const user = userFromToken(token);
  const nextPatient = requireText(patientName, "Patient name", 1, 80);
  const nextDate = requireDate(date);
  const nextTime = requireTime(time);
  const nextReason = requireText(reason, "Reason", 1, 500);

  return update((data) => {
    if (!data.users.some((item) => item.id === user.id)) {
      throw new ApiError(401, "Log in again.");
    }
    const appointment = {
      id: randomUUID(),
      userId: user.id,
      patientName: nextPatient,
      date: nextDate,
      time: nextTime,
      reason: nextReason,
      createdAt: new Date().toISOString(),
    };
    data.appointments.push(appointment);
    return { appointment: publicAppointment(appointment) };
  });
}

export async function listAppointments(token) {
  const user = userFromToken(token);
  const appointments = load()
    .appointments.filter((item) => item.userId === user.id)
    .sort((a, b) => a.date.localeCompare(b.date) || a.time.localeCompare(b.time))
    .map(publicAppointment);
  return { appointments };
}

export async function listUsers(token) {
  userFromToken(token);
  const data = load();
  const users = data.users
    .map((user) => ({
      id: user.id,
      name: user.name,
      email: user.email,
      createdAt: user.createdAt,
      appointmentCount: data.appointments.filter((item) => item.userId === user.id).length,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return { users };
}

export async function deleteUser({ token, userId }) {
  const actor = userFromToken(token);
  if (!userId || typeof userId !== "string") {
    throw new ApiError(400, "Choose a user to remove.");
  }
  if (actor.id === userId) {
    throw new ApiError(403, "You cannot remove your own account.");
  }

  return update((data) => {
    const index = data.users.findIndex((user) => user.id === userId);
    if (index === -1) throw new ApiError(404, "That user was not found.");
    const [removed] = data.users.splice(index, 1);
    data.appointments = data.appointments.filter((item) => item.userId !== userId);
    return { deleted: publicIdentity(removed) };
  });
}
