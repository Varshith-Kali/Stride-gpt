"use client";

import { useState, useCallback, useRef, useEffect } from "react";

export type AllowedAttachmentMime =
  | "image/png"
  | "image/jpeg"
  | "image/webp"
  | "application/pdf";

export interface UploadedImage {
  id: string;
  name: string;
  sizeLabel: string;
  mimeType: AllowedAttachmentMime;
  dataUrl: string;
  previewUrl: string;
}

const ALLOWED_TYPES = new Set<AllowedAttachmentMime>([
  "image/png",
  "image/jpeg",
  "image/webp",
  "application/pdf",
]);
const MAX_IMAGES = 5;
const MAX_BYTES = 4 * 1024 * 1024;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function sanitizeFilename(name: string): string {
  const cleaned = name
    .replace(/[\x00-\x1F\x7F/\\]+/g, "_")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, 180) || "attachment";
}

function hasValidMagicBytes(
  mimeType: AllowedAttachmentMime,
  bytes: Uint8Array
): boolean {
  if (mimeType === "image/png") {
    return (
      bytes.length >= 8 &&
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47 &&
      bytes[4] === 0x0d &&
      bytes[5] === 0x0a &&
      bytes[6] === 0x1a &&
      bytes[7] === 0x0a
    );
  }
  if (mimeType === "image/jpeg") {
    return (
      bytes.length >= 3 &&
      bytes[0] === 0xff &&
      bytes[1] === 0xd8 &&
      bytes[2] === 0xff
    );
  }
  if (mimeType === "image/webp") {
    return (
      bytes.length >= 12 &&
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50
    );
  }
  if (mimeType === "application/pdf") {
    return (
      bytes.length >= 5 &&
      bytes[0] === 0x25 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x44 &&
      bytes[3] === 0x46 &&
      bytes[4] === 0x2d
    );
  }
  return false;
}

let _idCounter = 0;
function nextId(): string {
  return `att_${Date.now()}_${_idCounter++}`;
}

export interface UseImageUploadResult {
  images: UploadedImage[];
  addFiles: (files: FileList | File[]) => Promise<string[]>;
  removeImage: (id: string) => void;
  clearAll: () => void;
  isFull: boolean;
}

export function useImageUpload(): UseImageUploadResult {
  const [images, setImages] = useState<UploadedImage[]>([]);
  const imagesRef = useRef<UploadedImage[]>([]);
  useEffect(() => {
    imagesRef.current = images;
  }, [images]);

  useEffect(() => {
    return () => {
      imagesRef.current.forEach((i) => {
        if (i.previewUrl) URL.revokeObjectURL(i.previewUrl);
      });
    };
  }, []);

  const addFiles = useCallback(
    async (files: FileList | File[]): Promise<string[]> => {
      const fileArray = Array.from(files);
      const errors: string[] = [];
      const existingCount = imagesRef.current.length;
      const toAdd: UploadedImage[] = [];

      for (const file of fileArray) {
        const safeName = sanitizeFilename(file.name);
        if (existingCount + toAdd.length >= MAX_IMAGES) {
          errors.push(`Maximum ${MAX_IMAGES} files allowed -- "${safeName}" skipped.`);
          continue;
        }
        const resolvedMime: AllowedAttachmentMime | null = ALLOWED_TYPES.has(
          file.type as AllowedAttachmentMime
        )
          ? (file.type as AllowedAttachmentMime)
          : safeName.toLowerCase().endsWith(".pdf")
            ? "application/pdf"
            : null;

        if (!resolvedMime) {
          errors.push(`"${safeName}" is not a supported format (PNG, JPEG, WebP, or PDF only).`);
          continue;
        }
        if (file.size <= 0) {
          errors.push(`"${safeName}" is empty.`);
          continue;
        }
        if (file.size > MAX_BYTES) {
          errors.push(`"${safeName}" exceeds the 4 MB limit (${formatBytes(file.size)}).`);
          continue;
        }

        const headerBuf = await file
          .slice(0, 16)
          .arrayBuffer()
          .catch(() => null);
        if (
          !headerBuf ||
          !hasValidMagicBytes(resolvedMime, new Uint8Array(headerBuf))
        ) {
          errors.push(`"${safeName}" failed file signature verification.`);
          continue;
        }

        const dataUrl = await new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result as string);
          reader.onerror = () => reject(new Error("FileReader error"));
          reader.readAsDataURL(file);
        }).catch(() => null);

        if (!dataUrl) {
          errors.push(`Failed to read "${safeName}".`);
          continue;
        }

        const normalizedDataUrl = dataUrl.startsWith(`data:${resolvedMime};base64,`)
          ? dataUrl
          : dataUrl.replace(/^data:[^;]*;base64,/, `data:${resolvedMime};base64,`);

        const previewUrl =
          resolvedMime === "application/pdf" ? "" : URL.createObjectURL(file);

        toAdd.push({
          id: nextId(),
          name: safeName,
          sizeLabel: formatBytes(file.size),
          mimeType: resolvedMime,
          dataUrl: normalizedDataUrl,
          previewUrl,
        });
      }

      if (toAdd.length > 0) {
        const room = Math.max(0, MAX_IMAGES - imagesRef.current.length);
        const accepted = toAdd.slice(0, room);
        const rejected = toAdd.slice(room);
        rejected.forEach((img) => {
          if (img.previewUrl) URL.revokeObjectURL(img.previewUrl);
        });
        if (accepted.length > 0) {
          const next = [...imagesRef.current, ...accepted];
          imagesRef.current = next;
          setImages(next);
        }
      }

      return errors;
    },
    []
  );

  const removeImage = useCallback((id: string) => {
    const img = imagesRef.current.find((i) => i.id === id);
    if (img && img.previewUrl) URL.revokeObjectURL(img.previewUrl);
    const next = imagesRef.current.filter((i) => i.id !== id);
    imagesRef.current = next;
    setImages(next);
  }, []);

  const clearAll = useCallback(() => {
    imagesRef.current.forEach((i) => {
      if (i.previewUrl) URL.revokeObjectURL(i.previewUrl);
    });
    imagesRef.current = [];
    setImages([]);
  }, []);

  return {
    images,
    addFiles,
    removeImage,
    clearAll,
    isFull: images.length >= MAX_IMAGES,
  };
}
