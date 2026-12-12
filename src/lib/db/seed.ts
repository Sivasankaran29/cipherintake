import type { DbExecutor } from './client';
import type { TemplateCategory, TemplateItemRule } from './types';

export interface SystemTemplateDefinition {
  id: string;
  name: string;
  category: TemplateCategory;
  description: string;
  items: TemplateItemRule[];
}

export const SYSTEM_COMPLIANCE_TEMPLATES: readonly SystemTemplateDefinition[] = [
  {
    id: 'tpl_sys_tax_pack',
    name: 'Tax Pack',
    category: 'TAX',
    description:
      'Standard individual and business tax preparation pack: government ID, W-2/1099 income statements, prior year return, and bank interest summary.',
    items: [
      {
        sortOrder: 0,
        label: 'Government Photo ID',
        instructions:
          'Upload a clear color scan or photo of an unexpired passport, driver license, or national ID card.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'PNG', 'JPEG', 'WEBP'],
        maxFileSizeMb: 15,
        pdfMinPages: 1,
        pdfMaxPages: 2,
        imageMinWidthPx: 800,
        imageMinHeightPx: 600,
      },
      {
        sortOrder: 1,
        label: 'W-2 / 1099 Income Statements',
        instructions:
          'Upload all W-2, 1099-NEC, 1099-MISC, or 1099-DIV wage and income forms for the current tax year.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF', 'PNG', 'JPEG'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 20,
        imageMinWidthPx: 800,
        imageMinHeightPx: 600,
      },
      {
        sortOrder: 2,
        label: 'Prior Year Tax Return (1040 / 1120)',
        instructions:
          'Upload your complete signed federal tax return from the prior filing year as a single PDF.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF'],
        maxFileSizeMb: 50,
        pdfMinPages: 1,
        pdfMaxPages: 150,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 3,
        label: 'Bank Interest Summary (1099-INT)',
        instructions:
          'Optional: upload 1099-INT statements or annual interest ledger exports from depository institutions.',
        required: false,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF', 'CSV', 'XLSX'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 25,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
    ],
  },
  {
    id: 'tpl_sys_kyc_aml',
    name: 'KYC/AML Onboarding',
    category: 'KYC_AML',
    description:
      'Regulated client due-diligence checklist: identity document, proof of address (< 90 days), incorporation certificate, and UBO declaration.',
    items: [
      {
        sortOrder: 0,
        label: 'Passport / National ID (Front & Back)',
        instructions:
          'Upload high-resolution front and back images or a multi-page PDF of your valid passport or national ID.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF', 'PNG', 'JPEG', 'WEBP'],
        maxFileSizeMb: 15,
        pdfMinPages: 1,
        pdfMaxPages: 4,
        imageMinWidthPx: 1000,
        imageMinHeightPx: 700,
      },
      {
        sortOrder: 1,
        label: 'Proof of Residential Address (< 90 days)',
        instructions:
          'Upload a utility bill, bank statement, or government tax notice dated within the last 90 days showing full name and residential address.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'PNG', 'JPEG'],
        maxFileSizeMb: 15,
        pdfMinPages: 1,
        pdfMaxPages: 5,
        imageMinWidthPx: 800,
        imageMinHeightPx: 600,
      },
      {
        sortOrder: 2,
        label: 'Certificate of Incorporation',
        instructions:
          'Upload the official Certificate of Incorporation or Articles of Organization issued by the corporate registry.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 50,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 3,
        label: 'Beneficial Ownership Declaration (UBO >= 25%)',
        instructions:
          'Upload the signed Ultimate Beneficial Ownership declaration listing all individuals holding 25% or more equity or control.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'DOCX'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 30,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
    ],
  },
  {
    id: 'tpl_sys_legal_discovery',
    name: 'Legal Discovery',
    category: 'LEGAL',
    description:
      'Litigation and legal matter intake pack: executed retainer, chronological correspondence bundle, financial ledger export, and witness sheet.',
    items: [
      {
        sortOrder: 0,
        label: 'Executed Retainer Agreement',
        instructions:
          'Upload the fully countersigned engagement letter or retainer agreement in PDF format.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 40,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 1,
        label: 'Chronological Correspondence Bundle (PDF)',
        instructions:
          'Compile relevant notices, emails, and written correspondence in chronological order as searchable PDF files.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF'],
        maxFileSizeMb: 100,
        pdfMinPages: 1,
        pdfMaxPages: 500,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 2,
        label: 'Financial Ledger Export',
        instructions:
          'Upload accounting ledger exports, transaction registers, or reconciliation schedules supporting the claim.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['XLSX', 'CSV', 'PDF'],
        maxFileSizeMb: 50,
        pdfMinPages: 1,
        pdfMaxPages: 300,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 3,
        label: 'Witness Contact Sheet',
        instructions:
          'Optional: upload a structured witness contact directory with names, roles, and preferred outreach methods.',
        required: false,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'DOCX', 'CSV', 'TXT'],
        maxFileSizeMb: 10,
        pdfMinPages: 1,
        pdfMaxPages: 20,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
    ],
  },
  {
    id: 'tpl_sys_medical_claim',
    name: 'Medical & Insurance Claim Pack',
    category: 'MEDICAL',
    description:
      'Protected health and insurance claim intake pack: claim form, diagnostic summary, itemized billing statement, and policy card.',
    items: [
      {
        sortOrder: 0,
        label: 'Claim Intake Form',
        instructions:
          'Upload the completed and signed insurer claim intake or authorization release form.',
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'DOCX'],
        maxFileSizeMb: 20,
        pdfMinPages: 1,
        pdfMaxPages: 15,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 1,
        label: 'Diagnostic / Physician Summary',
        instructions:
          'Upload attending physician clinical notes, diagnostic reports, or discharge summary.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF', 'PNG', 'JPEG'],
        maxFileSizeMb: 50,
        pdfMinPages: 1,
        pdfMaxPages: 100,
        imageMinWidthPx: 800,
        imageMinHeightPx: 600,
      },
      {
        sortOrder: 2,
        label: 'Itemized Billing Statement',
        instructions:
          'Upload itemized provider invoices or CPT/ICD-coded billing statements.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PDF', 'XLSX', 'CSV'],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 50,
        imageMinWidthPx: null,
        imageMinHeightPx: null,
      },
      {
        sortOrder: 3,
        label: 'Insurance Policy Card (Front & Back)',
        instructions:
          'Upload readable front and back scans or photos of your active insurance coverage card.',
        required: true,
        allowMultipleFiles: true,
        acceptedFormats: ['PNG', 'JPEG', 'WEBP', 'PDF'],
        maxFileSizeMb: 15,
        pdfMinPages: 1,
        pdfMaxPages: 2,
        imageMinWidthPx: 800,
        imageMinHeightPx: 500,
      },
    ],
  },
] as const;

const SYSTEM_SEED_TIMESTAMP = '2026-12-10T00:00:00.000Z';

/**
 * Idempotently seeds the 4 system compliance templates into `checklist_templates`.
 * Safe to call repeatedly across restarts and concurrent workers.
 */
export async function seedSystemTemplates(db: DbExecutor): Promise<void> {
  for (const tpl of SYSTEM_COMPLIANCE_TEMPLATES) {
    await db.execute(
      `INSERT INTO checklist_templates (
        id, workspace_id, is_system, name, category, description,
        items_json, is_archived, created_by_user_id, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (id) DO NOTHING`,
      [
        tpl.id,
        null,
        true,
        tpl.name,
        tpl.category,
        tpl.description,
        JSON.stringify(tpl.items),
        false,
        null,
        SYSTEM_SEED_TIMESTAMP,
        SYSTEM_SEED_TIMESTAMP,
      ],
    );
  }
}
