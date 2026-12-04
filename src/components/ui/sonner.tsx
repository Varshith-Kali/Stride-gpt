"use client";

import * as React from "react";
import { Toaster as Sonner, ToasterProps } from "sonner";

const Toaster = ({ ...props }: ToasterProps) => {
  return (
    <Sonner
      theme="light"
      position="bottom-right"
      className="toaster group"
      toastOptions={{
        classNames: {
          toast:
            "group toast !rounded-2xl !bg-white !text-neutral-900 !border !border-neutral-200/90 !border-l-[3px] !border-l-gold-500 !shadow-[0_4px_20px_-2px_rgba(0,0,0,0.08),0_2px_6px_-1px_rgba(122,28,33,0.06)] !px-4 !py-3.5 font-sans",
          title: "!text-xs sm:!text-sm !font-semibold !text-neutral-900 !tracking-tight",
          description: "!text-xs !text-neutral-500",
          actionButton:
            "!rounded-full !bg-brand-800 hover:!bg-brand-700 !text-white !text-xs !font-medium !px-3.5 !py-1.5 !h-auto transition-colors",
          cancelButton:
            "!rounded-full !bg-neutral-100 hover:!bg-neutral-200 !text-neutral-700 !text-xs !font-medium !px-3 !py-1.5 !h-auto transition-colors",
          closeButton:
            "!bg-white !border-neutral-200 !text-neutral-500 hover:!text-brand-800 hover:!border-brand-800/40",
          success: "!border-l-[3px] !border-l-green-600 [&_[data-icon]]:!text-green-600",
          error: "!border-l-[3px] !border-l-red-600 [&_[data-icon]]:!text-red-600",
          info: "!border-l-[3px] !border-l-gold-500 [&_[data-icon]]:!text-gold-600",
          warning: "!border-l-[3px] !border-l-orange-700 [&_[data-icon]]:!text-orange-700",
        },
      }}
      style={
        {
          "--normal-bg": "#ffffff",
          "--normal-text": "#171717",
          "--normal-border": "#e5e5e5",
          "--border-radius": "1rem",
        } as React.CSSProperties
      }
      {...props}
    />
  );
};

export { Toaster };
