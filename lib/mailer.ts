import nodemailer, { type Transporter } from "nodemailer";

type MailMessage = { to: string; subject: string; text: string };
type MailSender = (message: MailMessage) => Promise<void>;

let testMailSender: MailSender | null = null;
let transporter: Transporter | null = null;

export function isSmtpConfigured(): boolean {
  if (testMailSender) return true;
  return Boolean(
    process.env.SMTP_HOST &&
      process.env.SMTP_PORT &&
      process.env.SMTP_USER &&
      process.env.SMTP_PASSWORD &&
      process.env.SMTP_FROM &&
      process.env.HUNTERX_APP_URL,
  );
}

export function setMailSenderForTests(sender: MailSender | null): void {
  testMailSender = sender;
}

function getAppUrl(): URL {
  const value = process.env.HUNTERX_APP_URL;
  if (!value) throw new Error("HUNTERX_APP_URL is not configured.");
  const url = new URL(value);
  if ((url.protocol !== "https:" && url.hostname !== "localhost") || url.username || url.password) {
    throw new Error("HUNTERX_APP_URL must be an HTTPS origin (HTTP is allowed only on localhost).");
  }
  return url;
}

async function sendMail(message: MailMessage): Promise<void> {
  if (testMailSender) return testMailSender(message);
  if (!isSmtpConfigured()) throw new Error("SMTP is not configured.");

  const port = Number(process.env.SMTP_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("SMTP_PORT is invalid.");
  transporter ??= nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port,
    secure: port === 465,
    requireTLS: port !== 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD },
    tls: { minVersion: "TLSv1.2" },
    connectionTimeout: 8000,
    greetingTimeout: 8000,
    socketTimeout: 12_000,
  });
  await transporter.sendMail({ ...message, from: process.env.SMTP_FROM });
}

export async function sendVerificationEmail(to: string, token: string): Promise<void> {
  const link = new URL("/verify-email", getAppUrl());
  link.searchParams.set("token", token);
  await sendMail({
    to,
    subject: "Verify your HUNTERX account",
    text: `Verify your email address to finish creating your HUNTERX account:\n\n${link.toString()}\n\nThis link expires in 30 minutes. If you did not create this account, ignore this message.`,
  });
}

export async function sendPasswordResetEmail(to: string, token: string): Promise<void> {
  const link = new URL("/reset-password", getAppUrl());
  link.searchParams.set("token", token);
  await sendMail({
    to,
    subject: "Reset your HUNTERX password",
    text: `Use this one-time link to reset your HUNTERX password:\n\n${link.toString()}\n\nThis link expires in 30 minutes. If you did not request a password reset, ignore this message.`,
  });
}