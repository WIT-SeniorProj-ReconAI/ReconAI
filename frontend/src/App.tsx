import { useEffect, useState } from "react";
import { api } from "./api/client";

export default function App() {
  const [status, setStatus] = useState<string>("checking…");

  useEffect(() => {
    api
      .get<{ status: string }>("/health")
      .then((res) => setStatus(res.data.status))
      .catch(() => setStatus("unreachable"));
  }, []);

  return (
    <div className="min-h-screen flex flex-col items-center justify-center gap-2">
      <h1 className="text-3xl font-bold">ReconAI</h1>
      <p className="text-gray-600">
        API health: <span className="font-mono">{status}</span>
      </p>
    </div>
  );
}
