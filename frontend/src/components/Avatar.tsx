import { useState } from "react";

export const AVATAR_COLORS: Record<string, string> = { indigo: "#4f63d8", teal: "#12857a", green: "#2a8a5e", amber: "#b87a08", orange: "#c85d0e", red: "#c4403a", pink: "#b13a75", slate: "#566079" };

/** A round picture: the person's photo when they have added one, otherwise their initials on the colour they chose. */
export function Avatar({ name, username, color, size = 32, userId, photo }: { name?: string; username: string; color?: string; size?: number; userId?: number; photo?: number | null }) {
  const [broken, setBroken] = useState(false);
  const words = (name || "").trim().split(/\s+/).filter(Boolean);
  const initials = words.length > 1 ? words[0][0] + words[words.length - 1][0] : (words[0] || username).slice(0, 2);
  if (photo && userId && !broken) {
    return <img src={`/api/people/${userId}/avatar?v=${photo}`} alt="" width={size} height={size} onError={() => setBroken(true)} className="rounded-full object-cover shrink-0 bg-surface2" style={{ width: size, height: size }} />;
  }
  return (
    <span aria-hidden className="grid place-items-center rounded-full font-semibold uppercase text-white shrink-0 select-none" style={{ width: size, height: size, fontSize: Math.round(size * 0.38), background: AVATAR_COLORS[color || "indigo"] ?? AVATAR_COLORS.indigo }}>{initials}</span>
  );
}

/** Shrinks a chosen picture in the browser to a 256 px square JPEG, so what is uploaded is small and always the same kind of file. Returns base64. */
export async function shrinkPhoto(file: File): Promise<string> {
  const bmp = await createImageBitmap(file);
  const side = Math.min(bmp.width, bmp.height);
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = 256;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("This browser cannot resize pictures.");
  ctx.drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 256, 256);
  const blob: Blob | null = await new Promise((r) => canvas.toBlob(r, "image/jpeg", 0.85));
  if (!blob) throw new Error("Could not read that picture.");
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
