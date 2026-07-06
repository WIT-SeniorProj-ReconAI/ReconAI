import { LoaderCircle } from "lucide-react";

export function ThinkingIcon({ className = "" }: { className?: string }) {
  return (
    <LoaderCircle
      className={`h-4 w-4 shrink-0 animate-spin [animation-duration:2.5s] ${className}`}
      aria-hidden="true"
    />
  );
}
