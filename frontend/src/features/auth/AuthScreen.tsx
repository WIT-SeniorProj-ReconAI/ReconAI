import { useEffect, useState, type FormEvent } from "react";
import { login as loginUser, register as registerUser, type User } from "../../api/recon";
import { Button } from "../../components/ui/Button";

type AuthScreenProps = {
  initialError?: string | null;
  onAuthenticated: (user: User) => void;
};

export function AuthScreen({ initialError = null, onAuthenticated }: AuthScreenProps) {
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authLoading, setAuthLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(initialError);
  }, [initialError]);

  async function onAuthSubmit(e: FormEvent) {
    e.preventDefault();
    setAuthLoading(true);
    setError(null);
    try {
      const response =
        authMode === "login"
          ? await loginUser(email.trim(), password)
          : await registerUser(email.trim(), password);
      onAuthenticated(response.user);
      setPassword("");
    } catch (err) {
      const status = (err as { response?: { status?: number } }).response?.status;
      if (status === 409) setError("That email is already registered.");
      else if (status === 401) setError("Invalid email or password.");
      else setError("Authentication failed.");
    } finally {
      setAuthLoading(false);
    }
  }

  return (
    <div className="mx-auto flex min-h-screen max-w-md flex-col justify-center p-6">
      <header className="mb-6">
        <h1 className="text-3xl font-bold">ReconAI</h1>
        <p className="text-sm text-gray-500">Sign in to manage authorized targets and scans.</p>
      </header>

      {error && (
        <div className="mb-4 rounded border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-700">
          {error}
        </div>
      )}

      <form onSubmit={onAuthSubmit} className="space-y-4 rounded border p-4">
        <div className="flex rounded bg-gray-100 p-1 text-sm">
          <button
            type="button"
            onClick={() => setAuthMode("login")}
            className={`flex-1 rounded px-3 py-1.5 ${
              authMode === "login" ? "bg-white shadow-sm" : "text-gray-500"
            }`}
          >
            Login
          </button>
          <button
            type="button"
            onClick={() => setAuthMode("register")}
            className={`flex-1 rounded px-3 py-1.5 ${
              authMode === "register" ? "bg-white shadow-sm" : "text-gray-500"
            }`}
          >
            Register
          </button>
        </div>
        <label className="flex flex-col text-sm">
          <span className="text-gray-600">Email</span>
          <input
            className="rounded border px-2 py-1"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
        </label>
        <label className="flex flex-col text-sm">
          <span className="text-gray-600">Password</span>
          <input
            className="rounded border px-2 py-1"
            type="password"
            minLength={8}
            autoComplete={authMode === "login" ? "current-password" : "new-password"}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </label>
        <Button
          type="submit"
          variant="neutral"
          disabled={authLoading}
          size="md"
          className="w-full"
        >
          {authLoading ? "Working..." : authMode === "login" ? "Login" : "Create account"}
        </Button>
      </form>
    </div>
  );
}
