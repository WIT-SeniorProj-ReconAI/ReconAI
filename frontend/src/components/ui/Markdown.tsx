import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

export function Markdown({ children, className = "" }: { children: string; className?: string }) {
  return (
    <div className={`break-words ${className}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: (props) => (
            <a {...props} target="_blank" rel="noreferrer" className="text-indigo-600 underline" />
          ),
          code: (props) => (
            <code {...props} className="rounded bg-gray-200 px-1 py-0.5 font-mono text-[0.85em]" />
          ),
          ul: (props) => <ul {...props} className="my-1 list-disc space-y-0.5 pl-5" />,
          ol: (props) => <ol {...props} className="my-1 list-decimal space-y-0.5 pl-5" />,
          p: (props) => <p {...props} className="mb-1 last:mb-0" />,
          strong: (props) => <strong {...props} className="font-semibold" />,
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}
