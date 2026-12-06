import { randomBytes, pbkdf2Sync, createCipheriv } from "node:crypto";
export const rounds=600_000;
export function seal(data, passphrase) {
  if (typeof passphrase !== "string" || passphrase.trim()!==passphrase || passphrase.length < 16) throw Error("Set a viewer key with at least 16 characters and no leading/trailing spaces");
  const salt=randomBytes(16), iv=randomBytes(12);
  const key=pbkdf2Sync(passphrase,salt,rounds,32,"sha256");
  const aes=createCipheriv("aes-256-gcm",key,iv);
  aes.setAAD(Buffer.from("calendar-pages:v1"));
  const cipher=Buffer.concat([aes.update(JSON.stringify(data),"utf8"),aes.final(),aes.getAuthTag()]);
  return {v:1,salt:salt.toString("base64"),iv:iv.toString("base64"),ciphertext:cipher.toString("base64")};
}
