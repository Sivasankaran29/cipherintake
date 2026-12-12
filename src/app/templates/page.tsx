"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Copy, FolderPlus, Plus, Trash2 } from "lucide-react";
import { apiError } from "@/lib/client/api";
import { FirmShell } from "@/components/FirmShell";
import type { AcceptedFormat } from "@/lib/client/preflight";

interface TemplateItem {
  label: string;
  instructions: string;
  required: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
}

interface TemplateRecord {
  id: string;
  name: string;
  category: string;
  description: string;
  isSystem: boolean;
  items: TemplateItem[];
}

const ALL_FORMATS: AcceptedFormat[] = [
  "PDF",
  "PNG",
  "JPEG",
  "WEBP",
  "DOCX",
  "XLSX",
  "CSV",
  "TXT",
];

export default function TemplatesPage() {
  const [templates, setTemplates] = useState<TemplateRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [showBuilder, setShowBuilder] = useState(false);

  const [name, setName] = useState("");
  const [category, setCategory] = useState("CUSTOM");
  const [description, setDescription] = useState("");
  const [items, setItems] = useState<TemplateItem[]>([
    {
      label: "Government Photo ID",
      instructions: "Upload a clear front/back scan or PDF.",
      required: true,
      acceptedFormats: ["PDF", "PNG", "JPEG"],
      maxFileSizeMb: 25,
    },
  ]);
  const [error, setError] = useState<string | null>(null);

  const loadTemplates = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/v1/templates", {
        credentials: "include",
        cache: "no-store",
      });
      if (res.ok) {
        const data = await res.json();
        setTemplates([...(data.systemTemplates ?? []), ...(data.customTemplates ?? [])]);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/v1/templates", {
          credentials: "include",
          cache: "no-store",
        });
        if (res.ok && !cancelled) {
          const data = await res.json();
          setTemplates([...(data.systemTemplates ?? []), ...(data.customTemplates ?? [])]);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleClone = async (id: string) => {
    const res = await fetch(`/api/v1/templates/${id}/clone`, {
      method: "POST",
      credentials: "include",
    });
    if (res.ok) {
      await loadTemplates();
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const res = await fetch("/api/v1/templates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({
        name,
        category,
        description,
        items: items.map((item, sortOrder) => ({
          ...item,
          sortOrder,
          allowMultipleFiles: false,
          pdfMinPages: null,
          pdfMaxPages: null,
          imageMinWidthPx: null,
          imageMinHeightPx: null,
        })),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(apiError(data, "Failed to create template."));
      return;
    }
    setShowBuilder(false);
    setName("");
    setDescription("");
    await loadTemplates();
  };

  return (
    <FirmShell>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">
            Compliance Checklist Templates
          </h1>
          <p className="text-xs text-slate-400">
            Reusable blueprints with strict magic-byte, size, PDF page, and
            image resolution rules.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowBuilder(!showBuilder)}
          className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
        >
          <FolderPlus className="h-4 w-4" />
          {showBuilder ? "Cancel" : "New Custom Template"}
        </button>
      </div>

      {showBuilder && (
        <form
          onSubmit={handleCreate}
          className="mt-6 space-y-4 rounded-2xl border border-slate-800 bg-[#0f1624] p-6"
        >
          <h2 className="text-base font-semibold text-white">
            Custom Template Builder
          </h2>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Template Name
              </label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Wealth Management Onboarding"
                className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Category
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
              >
                <option value="CUSTOM">CUSTOM</option>
                <option value="TAX">TAX</option>
                <option value="KYC_AML">KYC_AML</option>
                <option value="LEGAL">LEGAL</option>
                <option value="MEDICAL">MEDICAL</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Description
            </label>
            <input
              type="text"
              required
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Brief compliance purpose"
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
            />
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">
                Checklist Items ({items.length})
              </span>
              <button
                type="button"
                onClick={() =>
                  setItems([
                    ...items,
                    {
                      label: "",
                      instructions: "",
                      required: true,
                      acceptedFormats: ["PDF"],
                      maxFileSizeMb: 25,
                    },
                  ])
                }
                className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:underline"
              >
                <Plus className="h-3.5 w-3.5" /> Add Item
              </button>
            </div>

            {items.map((item, idx) => (
              <div
                key={idx}
                className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <input
                    type="text"
                    required
                    value={item.label}
                    onChange={(e) => {
                      const next = [...items];
                      next[idx]!.label = e.target.value;
                      setItems(next);
                    }}
                    placeholder="Item label (e.g. W-2 Form)"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                  />
                  {items.length > 1 && (
                    <button
                      type="button"
                      onClick={() =>
                        setItems(items.filter((_, i) => i !== idx))
                      }
                      className="p-1.5 text-slate-400 hover:text-rose-400"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  )}
                </div>
                <input
                  type="text"
                  value={item.instructions}
                  onChange={(e) => {
                    const next = [...items];
                    next[idx]!.instructions = e.target.value;
                    setItems(next);
                  }}
                  placeholder="Instructions for client"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                />
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  {ALL_FORMATS.map((fmt) => {
                    const active = item.acceptedFormats.includes(fmt);
                    return (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => {
                          const next = [...items];
                          next[idx]!.acceptedFormats = active
                            ? next[idx]!.acceptedFormats.filter((f) => f !== fmt)
                            : [...next[idx]!.acceptedFormats, fmt];
                          setItems(next);
                        }}
                        className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                          active
                            ? "bg-emerald-600 text-white"
                            : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {fmt}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            className="rounded-xl bg-emerald-600 px-5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Save Template
          </button>
        </form>
      )}

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        {loading ? (
          <div className="text-xs text-slate-400">Loading templates...</div>
        ) : (
          templates.map((tpl) => (
            <div
              key={tpl.id}
              className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0f1624] p-6"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[10px] font-semibold text-cyan-300">
                    {tpl.category}
                  </span>
                  {tpl.isSystem && (
                    <span className="text-[10px] text-slate-500">
                      System Seeded
                    </span>
                  )}
                </div>
                <h2 className="mt-3 text-base font-semibold text-white">
                  {tpl.name}
                </h2>
                <p className="mt-1 text-xs text-slate-400">{tpl.description}</p>
                <ul className="mt-4 space-y-1.5 text-xs text-slate-300">
                  {tpl.items.map((it, i) => (
                    <li key={i} className="flex items-center justify-between">
                      <span>• {it.label}</span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {it.acceptedFormats.join(", ")}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="mt-5 flex items-center gap-2 border-t border-slate-800/80 pt-4">
                <Link
                  href={`/requests/new?templateId=${tpl.id}`}
                  className="flex-1 rounded-xl bg-emerald-600/90 py-2 text-center text-xs font-semibold text-white hover:bg-emerald-500"
                >
                  Use Template
                </Link>
                <button
                  type="button"
                  onClick={() => handleClone(tpl.id)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
                >
                  <Copy className="h-3.5 w-3.5" />
                  Clone
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </FirmShell>
  );
}
