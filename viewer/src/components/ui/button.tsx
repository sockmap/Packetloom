import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "@/lib/cn";

const styles = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 font-bold transition-colors disabled:pointer-events-none disabled:opacity-45",
  {
    variants: {
      variant: {
        solid: "patch bg-dye text-on-dye hover:bg-iron hover:text-linen",
        outline: "patch bg-linen-pale text-iron hover:bg-linen-deep",
        quiet: "text-iron underline decoration-dashed underline-offset-4 hover:bg-linen-deep",
      },
      size: { normal: "min-h-12 px-5", small: "h-9 px-3", icon: "size-11" },
    },
    defaultVariants: { variant: "outline", size: "normal" },
  },
);

type ButtonProps = ComponentProps<"button"> & VariantProps<typeof styles>;

export function Button({ className, variant, size, type = "button", ...props }: ButtonProps) {
  return <button type={type} className={cn(styles({ variant, size }), className)} {...props} />;
}
