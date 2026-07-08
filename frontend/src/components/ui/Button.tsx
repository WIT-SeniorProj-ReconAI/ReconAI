import type { AnchorHTMLAttributes, ButtonHTMLAttributes, ReactNode } from "react";

type ButtonVariant = "primary" | "neutral" | "secondary" | "ghost" | "selected";
type ButtonSize = "sm" | "md" | "icon";

const VARIANTS: Record<ButtonVariant, string> = {
  primary: "border-blue-600 bg-blue-600 text-white hover:bg-blue-500",
  neutral: "border-gray-800 bg-gray-800 text-white hover:bg-gray-700",
  secondary: "border-gray-300 bg-white text-gray-700 hover:bg-gray-50",
  ghost: "border-transparent bg-transparent text-gray-600 hover:bg-gray-100 hover:text-gray-800",
  selected: "border-gray-900 bg-gray-900 text-white",
};

const SIZES: Record<ButtonSize, string> = {
  sm: "h-8 px-3 text-sm",
  md: "h-9 px-3.5 text-sm",
  icon: "h-8 w-8 p-0",
};

const BASE =
  "inline-flex shrink-0 items-center justify-center gap-1.5 rounded border font-medium " +
  "transition focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 " +
  "focus-visible:ring-offset-1 disabled:cursor-default disabled:opacity-50";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: ReactNode;
};

type ButtonLinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: ReactNode;
};

function classes(variant: ButtonVariant, size: ButtonSize, className = ""): string {
  return `${BASE} ${VARIANTS[variant]} ${SIZES[size]} ${className}`.trim();
}

export function Button({
  variant = "secondary",
  size = "sm",
  icon,
  className,
  type = "button",
  children,
  ...props
}: ButtonProps) {
  return (
    <button type={type} className={classes(variant, size, className)} {...props}>
      {icon}
      {children}
    </button>
  );
}

export function ButtonLink({
  variant = "secondary",
  size = "sm",
  icon,
  className,
  children,
  ...props
}: ButtonLinkProps) {
  return (
    <a className={classes(variant, size, className)} {...props}>
      {icon}
      {children}
    </a>
  );
}
