import { ChevronLeft, ChevronRight } from "lucide-react";
import { paginationItems } from "../../lib/pagination";

type PaginatorProps = {
  page: number;
  pageCount: number;
  onPageChange: (page: number) => void;
};

export function Paginator({ page, pageCount, onPageChange }: PaginatorProps) {
  return (
    <nav className="inline-flex items-center overflow-hidden rounded-full border border-gray-300 bg-white text-sm text-gray-600">
      <button
        type="button"
        onClick={() => onPageChange(Math.max(1, page - 1))}
        disabled={page === 1}
        aria-label="Previous scan page"
        className="inline-flex h-8 w-9 items-center justify-center border-r border-gray-300 hover:bg-gray-50 disabled:cursor-default disabled:text-gray-300"
      >
        <ChevronLeft className="h-4 w-4" aria-hidden="true" />
      </button>
      {paginationItems(page, pageCount).map((item, index) =>
        item === "ellipsis" ? (
          <span
            key={`ellipsis-${index}`}
            className="inline-flex h-8 min-w-8 items-center justify-center px-1 text-gray-400"
          >
            ...
          </span>
        ) : (
          <button
            key={item}
            type="button"
            onClick={() => onPageChange(item)}
            aria-current={item === page ? "page" : undefined}
            className={`inline-flex h-8 min-w-8 items-center justify-center px-2 ${
              item === page ? "bg-blue-600 text-white" : "hover:bg-gray-50"
            }`}
          >
            {item}
          </button>
        ),
      )}
      <button
        type="button"
        onClick={() => onPageChange(Math.min(pageCount, page + 1))}
        disabled={page === pageCount}
        aria-label="Next scan page"
        className="inline-flex h-8 w-9 items-center justify-center border-l border-gray-300 hover:bg-gray-50 disabled:cursor-default disabled:text-gray-300"
      >
        <ChevronRight className="h-4 w-4" aria-hidden="true" />
      </button>
    </nav>
  );
}
