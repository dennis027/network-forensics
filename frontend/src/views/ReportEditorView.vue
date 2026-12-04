<script setup lang="ts">
import DownloadButton from "@/components/DownloadButton.vue";
// Report editor: the analyst writes the narrative (summary, conclusions) and picks sections; the
// rest is generated from the case. The preview is exactly what the exports contain.
import { computed, onMounted, ref } from "vue";
import { api, ApiError } from "@/api/client";
import type { Report, ReportOptions, Severity } from "@/api/analysis";
import { formatBytes, formatDateTime, formatNumber } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import AppIcon from "@/components/AppIcon.vue";
import ErrorBanner from "@/components/ErrorBanner.vue";
import SeverityBadge from "@/components/SeverityBadge.vue";

interface Finding {
  id: number; title: string; rule_id: string; severity: Severity; confidence: number; status: string; explanation: string;
  attack: { id: string; name: string }[]; src_ip: string | null; dst_ip: string | null; first_seen: string; last_seen: string;
  event_count: number; evidence: string; verdict_note: string; triaged_by: string | null;
}
interface Snapshot {
  report: { generated_at: string };
  investigation: { case_number: string; title: string; lead: string | null; members: string[]; opened: string; status: string };
  evidence: { id: string; name: string; size_bytes: number; sha256: string; integrity: string; custody?: unknown[] }[];
  methodology: { pipelines: string[]; tools: Record<string, string>; statement: string; suricata_rule_files: string[] };
  telemetry: { counts: Record<string, number>; first_seen: string | null; last_seen: string | null; total_bytes: number } | null;
  findings: { confirmed: Finding[]; open: Finding[]; dismissed: Finding[]; suppressed_count: number };
  indicators: { type: string; value: string; severity: string; scope: string; seen: boolean; sightings: number }[];
  notes: { at: string; author: string; body: string; pinned: boolean }[];
  timeline: unknown[];
  attack: { id: string; name: string; tactic: string; confirmed: number; open: number }[];
  integrity: { sha256: string };
}

const props = defineProps<{ id: string }>();
const auth = useAuth();
const report = ref<Report | null>(null);
const snap = ref<Snapshot | null>(null);
const form = ref({ title: "", summary: "", conclusions: "", options: {} as ReportOptions });
const error = ref<string | null>(null);
const saving = ref(false);
const dirty = ref(false);

const OPTIONS: [keyof ReportOptions, string][] = [
  ["include_open", "Open (untriaged) detections"],
  ["include_dismissed", "Dismissed detections (benign / false positive)"],
  ["include_notes", "Case notes"],
  ["include_custody", "Chain of custody per evidence item"],
  ["include_timeline", "Timeline"],
  ["include_telemetry", "Telemetry summary"],
];

const isFinal = computed(() => report.value?.status === "final");
const canEdit = computed(() => !isFinal.value && auth.user?.role !== "viewer");
const canFinalize = computed(() => !isFinal.value && (auth.isAdmin || auth.user?.role === "lead"));

function fill(r: Report) {
  report.value = r;
  form.value = { title: r.title, summary: r.summary, conclusions: r.conclusions, options: { ...r.options } };
  dirty.value = false;
}

async function refreshPreview() {
  snap.value = await api.get<Snapshot>(`/api/reports/${props.id}/preview/`);
}

async function save() {
  saving.value = true;
  error.value = null;
  try {
    fill(await api.patch<Report>(`/api/reports/${props.id}/`, form.value));
    await refreshPreview();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not save.";
  } finally {
    saving.value = false;
  }
}

async function finalize() {
  if (dirty.value) await save();
  if (!confirm("Finalise this report? Its content is frozen and sealed with a SHA-256 digest; it cannot be edited afterwards.")) return;
  error.value = null;
  try {
    fill(await api.post<Report>(`/api/reports/${props.id}/finalize/`, {}));
    await refreshPreview();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not finalise.";
  }
}

const exportUrl = (type: string) => `/api/reports/${props.id}/export/?type=${type}`;

onMounted(async () => {
  try {
    fill(await api.get<Report>(`/api/reports/${props.id}/`));
    await refreshPreview();
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not load the report.";
  }
});
</script>

<template>
  <div class="page">
    <RouterLink to="/reports" class="text-xs text-ink-400 hover:text-ink-200">← Reports</RouterLink>
    <ErrorBanner :message="error" />
    <template v-if="report">
      <header class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div class="flex items-center gap-2">
            <h1 class="page-title">{{ report.title }}</h1>
            <span :class="['rounded px-1.5 py-0.5 text-[11px]', isFinal ? 'bg-emerald-900/50 text-emerald-300' : 'bg-ink-700 text-ink-300']">{{ report.status }}</span>
          </div>
          <RouterLink :to="`/investigations/${report.investigation}`" class="text-ink-400 hover:text-ink-200">{{ report.case_number }} · {{ report.investigation_title }}</RouterLink>
          <p v-if="isFinal" class="mt-1 text-xs text-ink-400">
            Finalised by {{ report.finalized_by }}, {{ formatDateTime(report.finalized_at) }} · SHA-256 <span class="mono break-all">{{ report.snapshot_sha256 }}</span>
          </p>
        </div>
        <div class="flex flex-wrap gap-2">
          <DownloadButton class="btn-ghost" :path="exportUrl('pdf')"><AppIcon name="download" /> PDF</DownloadButton>
          <DownloadButton class="btn-ghost" :path="exportUrl('json')"><AppIcon name="download" /> JSON</DownloadButton>
          <DownloadButton class="btn-ghost" :path="exportUrl('csv')"><AppIcon name="download" /> CSV</DownloadButton>
          <button v-if="canFinalize" class="btn-primary" @click="finalize"><AppIcon name="check" /> Finalise</button>
        </div>
      </header>

      <div class="grid gap-4 xl:grid-cols-[420px_1fr]">
        <form class="panel h-fit space-y-3 p-4" @submit.prevent="save" @input="dirty = true" @change="dirty = true">
          <div>
            <label class="label" for="rep-title">Title</label>
            <input id="rep-title" v-model="form.title" class="input" :disabled="!canEdit" maxlength="200" />
          </div>
          <div>
            <label class="label" for="rep-summary">Executive summary <span class="text-ink-500">(required to finalise)</span></label>
            <textarea id="rep-summary" v-model="form.summary" class="input min-h-[140px]" :disabled="!canEdit"
              placeholder="What happened, what was affected, how confident are we?" />
          </div>
          <div>
            <label class="label" for="rep-concl">Conclusions and recommendations</label>
            <textarea id="rep-concl" v-model="form.conclusions" class="input min-h-[120px]" :disabled="!canEdit" />
          </div>
          <fieldset class="space-y-1">
            <legend class="label">Sections</legend>
            <label v-for="[key, label] in OPTIONS" :key="key" class="flex items-center gap-2 text-xs text-ink-300">
              <input v-model="form.options[key]" type="checkbox" :disabled="!canEdit" /> {{ label }}
            </label>
          </fieldset>
          <div v-if="canEdit" class="flex items-center justify-end gap-2">
            <span v-if="dirty" class="text-xs text-ink-500">Unsaved changes</span>
            <button class="btn-primary" :disabled="saving">Save and refresh preview</button>
          </div>
          <p v-if="isFinal" class="text-xs text-ink-500">Final reports are immutable. Create a new report to revise the findings.</p>
        </form>

        <article v-if="snap" class="panel space-y-6 p-6">
          <section>
            <h2 class="text-lg font-semibold">{{ report.title }}</h2>
            <p class="text-xs text-ink-400">{{ snap.investigation.case_number }} · {{ snap.investigation.title }} · lead {{ snap.investigation.lead ?? "—" }}
              · generated {{ formatDateTime(snap.report.generated_at) }}</p>
          </section>
          <section>
            <h3 class="panel-title mb-1">Executive summary</h3>
            <p class="whitespace-pre-wrap text-ink-200">{{ form.summary || "— not written yet —" }}</p>
          </section>
          <section v-if="form.conclusions">
            <h3 class="panel-title mb-1">Conclusions</h3>
            <p class="whitespace-pre-wrap text-ink-200">{{ form.conclusions }}</p>
          </section>

          <section>
            <h3 class="panel-title mb-2">Findings</h3>
            <p class="mb-2 text-xs text-ink-400">{{ snap.findings.confirmed.length }} confirmed · {{ snap.findings.open.length }} open
              · {{ snap.findings.dismissed.length }} dismissed shown · {{ snap.findings.suppressed_count }} suppressed</p>
            <template v-for="[label, list] in ([['Confirmed (analyst verdict)', snap.findings.confirmed], ['Open hypotheses', snap.findings.open], ['Dismissed', snap.findings.dismissed]] as [string, Finding[]][])" :key="label">
              <div v-if="list.length" class="mb-3">
                <h4 class="mb-1 text-sm font-medium text-ink-300">{{ label }}</h4>
                <ul class="space-y-2">
                  <li v-for="f in list" :key="f.id" class="rounded border border-ink-700 p-2">
                    <div class="flex flex-wrap items-center gap-2"><SeverityBadge :severity="f.severity" /><span class="font-medium text-ink-100">{{ f.title }}</span>
                      <span class="mono text-xs text-ink-500">{{ f.attack.map((t) => t.id).join(" ") }}</span></div>
                    <p class="mt-1 text-xs text-ink-300">{{ f.explanation }}</p>
                    <p v-if="f.verdict_note" class="mt-1 text-xs text-emerald-300/90">Verdict ({{ f.triaged_by }}): {{ f.verdict_note }}</p>
                  </li>
                </ul>
              </div>
            </template>
          </section>

          <section v-if="snap.attack.length">
            <h3 class="panel-title mb-1">MITRE ATT&amp;CK coverage</h3>
            <table class="w-full text-xs">
              <tbody class="divide-y divide-ink-800">
                <tr v-for="t in snap.attack" :key="t.id"><td class="py-1 text-ink-400">{{ t.tactic }}</td><td class="mono">{{ t.id }}</td><td>{{ t.name }}</td>
                  <td class="text-right">{{ t.confirmed }} confirmed · {{ t.open }} open</td></tr>
              </tbody>
            </table>
          </section>

          <section>
            <h3 class="panel-title mb-1">Evidence</h3>
            <table class="w-full text-xs">
              <tbody class="divide-y divide-ink-800">
                <tr v-for="e in snap.evidence" :key="e.id"><td class="py-1">{{ e.name }}</td><td>{{ formatBytes(e.size_bytes) }}</td>
                  <td class="mono break-all text-ink-400">{{ e.sha256 }}</td><td>{{ e.integrity }}</td>
                  <td v-if="e.custody" class="text-ink-400">{{ e.custody.length }} custody events</td></tr>
              </tbody>
            </table>
          </section>

          <section v-if="snap.indicators.length">
            <h3 class="panel-title mb-1">Indicators</h3>
            <ul class="grid gap-1 text-xs sm:grid-cols-2">
              <li v-for="i in snap.indicators" :key="i.type + i.value" class="mono break-all">
                <span class="text-ink-500">{{ i.type }}</span> {{ i.value }} <span :class="i.seen ? 'text-orange-300' : 'text-ink-500'">{{ i.seen ? `seen ×${i.sightings}` : "not seen" }}</span>
              </li>
            </ul>
          </section>

          <section v-if="snap.telemetry">
            <h3 class="panel-title mb-1">Telemetry</h3>
            <p class="text-xs text-ink-300">{{ formatDateTime(snap.telemetry.first_seen) }} → {{ formatDateTime(snap.telemetry.last_seen) }} · {{ formatBytes(snap.telemetry.total_bytes) }}</p>
            <p class="text-xs text-ink-400"><span v-for="(n, k) in snap.telemetry.counts" :key="k" class="mr-3">{{ k }} {{ formatNumber(n) }}</span></p>
          </section>

          <section>
            <h3 class="panel-title mb-1">Methodology</h3>
            <p class="text-xs text-ink-300">{{ snap.methodology.statement }}</p>
            <p class="mt-1 text-xs text-ink-400">Pipeline {{ snap.methodology.pipelines.join(", ") || "—" }} ·
              <span v-for="(v, k) in snap.methodology.tools" :key="k" class="mr-2">{{ k }} {{ v }}</span></p>
          </section>

          <section v-if="snap.notes.length">
            <h3 class="panel-title mb-1">Notes</h3>
            <ul class="space-y-1 text-xs"><li v-for="(n, i) in snap.notes" :key="i"><span class="text-ink-500">{{ formatDateTime(n.at) }} {{ n.author }}:</span> {{ n.body }}</li></ul>
          </section>

          <footer class="border-t border-ink-700 pt-2 text-[11px] text-ink-500">
            {{ snap.timeline.length }} timeline events · content SHA-256 <span class="mono break-all">{{ snap.integrity.sha256 }}</span>
            <template v-if="!isFinal"> (draft: the digest changes as the case changes)</template>
          </footer>
        </article>
      </div>
    </template>
  </div>
</template>
