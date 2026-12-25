import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";

const styles = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-lg text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-45",
  {
    variants: {
      variant: {
        solid: "bg-brand text-on-brand hover:opacity-90",
        outline: "border border-line bg-surface text-ink hover:bg-raised",
        quiet: "text-ink hover:bg-raised",
      },
      size: { normal: "h-10 px-4", small: "h-8 px-3", icon: "size-10" },
    },
    defaultVariants: { variant: "outline", size: "normal" },
  },
);

type ButtonProps = ComponentProps<"button"> & VariantProps<typeof styles>;

export function Button({ className, variant, size, type = "button", ...props }: ButtonProps) {
  return <button type={type} className={cn(styles({ variant, size }), className)} {...props} />;
}
