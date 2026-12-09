import { memo, type RefObject } from "react";
import type { ContentCategory, StatusGroup } from "../types/netpane";
import {
  AlertTriangleIcon,
  CloseIcon,
  LockIcon,
  RotateCcwIcon,
  SearchIcon,
  StarIcon,
} from "./Icons";

export const CONTENT_CATEGORY_CHIPS: readonly { id: ContentCategory; label: string }[] = [
  { id: "json", label: "JSON" },
  { id: "html", label: "HTML" },
  { id: "xml", label: "XML" },
  { id: "js", label: "JS" },
  { id: "css", label: "CSS" },
  { id: "form", label: "Form" },
  { id: "media", label: "Media" },
  { id: "grpc", label: "gRPC" },
];

export const STATUS_GROUP_CHIPS: readonly { id: StatusGroup; label: string; tone: string }[] = [
  { id: "s1xx", label: "1xx", tone: "info" },
  { id: "s2xx", label: "2xx", tone: "ok" },
  { id: "s3xx", label: "3xx", tone: "redirect" },
  { id: "s4xx", label: "4xx", tone: "client-err" },
  { id: "s5xx", label: "5xx", tone: "server-err" },
];

export const METHOD_OPTIONS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "CONNECT",
] as const;

export interface FilterBarProps {
  searchQuery: string;
  useRegex: boolean;
  searchHeaders: boolean;
  searchBodies: boolean;
  selectedMethods: readonly string[];
  selectedStatusGroups: readonly StatusGroup[];
  selectedContentCategories: readonly ContentCategory[];
  pinnedOnly: boolean;
  mitmOnly: boolean;
  hasActiveFilters: boolean;
  queryLoading: boolean;
  queryError: string | null;
  searchInputRef: RefObject<HTMLInputElement | null>;
  onSearchChange: (value: string) => void;
  onToggleRegex: () => void;
  onToggleSearchHeaders: () => void;
  onToggleSearchBodies: () => void;
  onToggleMethod: (method: string) => void;
  onToggleStatusGroup: (group: StatusGroup) => void;
  onToggleContentCategory: (category: ContentCategory) => void;
  onClearContentCategories: () => void;
  onTogglePinnedOnly: () => void;
  onToggleMitmOnly: () => void;
  onResetFilters: () => void;
}

export const FilterBar = memo(function FilterBar({
  searchQuery,
  useRegex,
  searchHeaders,
  searchBodies,
  selectedMethods,
  selectedStatusGroups,
  selectedContentCategories,
  pinnedOnly,
  mitmOnly,
  hasActiveFilters,
  queryLoading,
  queryError,
  searchInputRef,
  onSearchChange,
  onToggleRegex,
  onToggleSearchHeaders,
  onToggleSearchBodies,
  onToggleMethod,
  onToggleStatusGroup,
  onToggleContentCategory,
  onClearContentCategories,
  onTogglePinnedOnly,
  onToggleMitmOnly,
  onResetFilters,
}: FilterBarProps) {
  const allContentSelected = selectedContentCategories.length === 0;

  return (
    <section className="filter-bar" aria-label="Traffic filters" data-testid="filter-bar">
      <div className="filter-bar-row filter-bar-top">
        <div className={`filter-search-box ${queryError ? "filter-search-box-error" : ""}`}>
          <SearchIcon size={13} className="search-icon" />
          <input
            ref={searchInputRef}
            type="text"
            className="search-input"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={
              searchHeaders || searchBodies
                ? "Search URL, headers, bodies…"
                : "Filter host, path, status…"
            }
            aria-label="Filter flows"
            data-testid="filter-search-input"
          />

          {queryLoading && (
            <span
              className="filter-loading-pill mono"
              data-testid="filter-query-loading"
              aria-live="polite"
            >
              Searching…
            </span>
          )}

          {searchQuery ? (
            <button
              type="button"
              className="search-clear-btn"
              onClick={() => onSearchChange("")}
              aria-label="Clear search query"
            >
              <CloseIcon size={11} />
            </button>
          ) : (
            <kbd className="kbd search-kbd">/</kbd>
          )}

          <div className="filter-scope-group" role="group" aria-label="Search scope">
            <button
              type="button"
              className={`scope-pill mono ${useRegex ? "scope-pill-active" : ""}`}
              onClick={onToggleRegex}
              aria-pressed={useRegex}
              title="Toggle Regular Expression search (.*)"
              data-testid="filter-toggle-regex"
            >
              Regex (.*)
            </button>
            <button
              type="button"
              className={`scope-pill ${searchHeaders ? "scope-pill-active" : ""}`}
              onClick={onToggleSearchHeaders}
              aria-pressed={searchHeaders}
              title="Include request & response headers in backend search"
              data-testid="filter-toggle-headers"
            >
              Headers
            </button>
            <button
              type="button"
              className={`scope-pill ${searchBodies ? "scope-pill-active" : ""}`}
              onClick={onToggleSearchBodies}
              aria-pressed={searchBodies}
              title="Include decoded request & response bodies in backend search"
              data-testid="filter-toggle-body"
            >
              Body
            </button>
          </div>
        </div>

        <div className="filter-special-group">
          <button
            type="button"
            className={`filter-chip filter-chip-special ${pinnedOnly ? "filter-chip-active filter-chip-amber" : ""}`}
            onClick={onTogglePinnedOnly}
            aria-pressed={pinnedOnly}
            title="Show only flows from pinned domains"
            data-testid="filter-chip-pinned"
          >
            <StarIcon size={11} filled={pinnedOnly} />
            <span>Pinned</span>
          </button>

          <button
            type="button"
            className={`filter-chip filter-chip-special ${mitmOnly ? "filter-chip-active filter-chip-green" : ""}`}
            onClick={onToggleMitmOnly}
            aria-pressed={mitmOnly}
            title="Show only SSL MITM decrypted HTTPS flows"
            data-testid="filter-chip-mitm"
          >
            <LockIcon size={11} />
            <span>HTTPS MITM</span>
          </button>

          {hasActiveFilters && (
            <button
              type="button"
              className="filter-reset-btn"
              onClick={onResetFilters}
              data-testid="filter-reset-btn"
            >
              <RotateCcwIcon size={11} />
              <span>Reset Filters</span>
            </button>
          )}
        </div>
      </div>

      {queryError && (
        <div className="filter-error-banner mono" role="alert" data-testid="filter-query-error">
          <AlertTriangleIcon size={12} />
          <span>{queryError}</span>
        </div>
      )}

      <div className="filter-bar-row filter-bar-chips">
        <div className="filter-chip-group" role="group" aria-label="Content type filters">
          <button
            type="button"
            className={`filter-chip ${allContentSelected ? "filter-chip-active" : ""}`}
            onClick={onClearContentCategories}
            aria-pressed={allContentSelected}
            data-testid="filter-category-all"
          >
            All
          </button>
          {CONTENT_CATEGORY_CHIPS.map((cat) => {
            const active = selectedContentCategories.includes(cat.id);
            return (
              <button
                key={cat.id}
                type="button"
                className={`filter-chip ${active ? "filter-chip-active" : ""}`}
                onClick={() => onToggleContentCategory(cat.id)}
                aria-pressed={active}
                data-testid={`filter-category-${cat.id}`}
              >
                {cat.label}
              </button>
            );
          })}
        </div>

        <span className="filter-divider" aria-hidden="true" />

        <div className="filter-chip-group" role="group" aria-label="Status group filters">
          {STATUS_GROUP_CHIPS.map((sg) => {
            const active = selectedStatusGroups.includes(sg.id);
            return (
              <button
                key={sg.id}
                type="button"
                className={`filter-chip mono filter-chip-status-${sg.tone} ${active ? "filter-chip-active" : ""}`}
                onClick={() => onToggleStatusGroup(sg.id)}
                aria-pressed={active}
                data-testid={`filter-status-${sg.id}`}
              >
                {sg.label}
              </button>
            );
          })}
        </div>

        <span className="filter-divider" aria-hidden="true" />

        <div className="filter-chip-group" role="group" aria-label="HTTP method filters">
          {METHOD_OPTIONS.map((method) => {
            const active = selectedMethods.includes(method);
            return (
              <button
                key={method}
                type="button"
                className={`filter-chip mono ${active ? "filter-chip-active" : ""}`}
                onClick={() => onToggleMethod(method)}
                aria-pressed={active}
                data-testid={`filter-method-${method.toLowerCase()}`}
              >
                {method}
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
});
