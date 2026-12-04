<script setup lang="ts">
// One detection: the hypothesis (what the rule saw, in numbers), the supporting events, and
// the analyst's conclusion (triage verdict). Suppression creates an allowlist entry.
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useRouter } from "vue-router";
import { api, ApiError } from "@/api/client";
import { CLOSED_TRIAGE, TRIAGE_LABELS, pivotQuery, type Detection, type TriageStatus } from "@/api/analysis";
import { formatDateTime, formatNumber } from "@/utils/format";
import { useAuth } from "@/stores/auth";
import AppIcon from "./AppIcon.vue";
import ErrorBanner from "./ErrorBanner.vue";
import PacketViewer from "./PacketViewer.vue";
import SeverityBadge from "./SeverityBadge.vue";
import TriageBadge from "./TriageBadge.vue";

const props = defineProps<{ detection: Detection; canEdit: boolean }>();
const emit = defineEmits<{ close: []; changed: [d: Detection] }>();
const router = useRouter();
const auth = useAuth();

const d = ref<Detection>({ ...props.detection });
const status = ref<TriageStatus>(d.value.status);
const note = ref(d.value.verdict_note);
const saving = ref(false);
const error = ref<string | null>(null);
const packetsUid = ref<string | null>(null);

const suppressOpen = ref(false);
const sup = ref({ match: "src_ip", ruleOnly: true, global: false, reason: "", days: "" });
const domain = computed(() => String(d.value.entities.domain ?? ""));

async function save() {
  error.value = null;
  if (CLOSED_TRIAGE.includes(status.value) && !note.value.trim()) {
    error.value = "Explain the verdict: closing a detection needs a note.";
    return;
  }
  saving.value = true;
  try {
    d.value = await api.patch<Detection>(`/api/detections/${d.value.id}/`, { status: status.value, verdict_note: note.value });
    emit("changed", d.value);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not save.";
  } finally {
    saving.value = false;
  }
}

async function suppress() {
  error.value = null;
  const s = sup.value;
  const body: Record<string, unknown> = { reason: s.reason, rule_id: s.ruleOnly ? d.value.rule_id : "" };
  if (s.match === "src_ip") body.ip = d.value.src_ip;
  else if (s.match === "dst_ip") body.ip = d.value.dst_ip;
  else if (s.match === "domain") body.domain = domain.value;
  if (s.match === "rule") body.rule_id = d.value.rule_id;
  if (!s.global || s.match === "rule") body.investigation = d.value.investigation;
  if (s.days) body.expires_at = new Date(Date.now() + Number(s.days) * 86400_000).toISOString();
  try {
    await api.post("/api/suppressions/", body);
    d.value = await api.get<Detection>(`/api/detections/${d.value.id}/`);
    suppressOpen.value = false;
    emit("changed", d.value);
  } catch (e) {
    error.value = e instanceof ApiError ? e.fieldMessage() : "Could not create the suppression.";
  }
}

function showEvents() {
  router.push(pivotQuery(d.value));
}

const metrics = computed(() => Object.entries(d.value.metrics).filter(([, v]) => typeof v !== "object"));
const entities = computed(() =>
  Object.entries(d.value.entities).filter(([, v]) => v !== "" && v !== null && !(Array.isArray(v) && !v.length)),
);
const fmt = (v: unknown) => (Array.isArray(v) ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v));

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape" && !packetsUid.value) emit("close");
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="fixed inset-0 !m-0 z-40 flex justify-end bg-black/40" @mousedown.self="emit('close')">
    <aside class="flex h-full w-full max-w-2xl flex-col border-l border-ink-700 bg-ink-900 shadow-2xl" role="dialog" aria-modal="true" aria-label="Detection">
      <header class="panel-header items-start">
        <div class="min-w-0">
          <div class="mb-1 flex flex-wrap items-center gap-2">
            <SeverityBadge :severity="d.severity" />
            <TriageBadge :status="d.status" />
            <span v-if="d.suppressed" class="rounded bg-ink-700 px-1.5 py-0.5 text-[11px] text-ink-300">suppressed</span>
            <span class="text-xs text-ink-400">{{ d.case_number }} · {{ d.evidence_name }}</span>
          </div>
          <h2 class="font-semibold text-ink-100">{{ d.title }}</h2>
        </div>
        <button class="text-ink-400 hover:text-ink-100" aria-label="Close" @click="emit('close')"><AppIcon name="x" /></button>
      </header>

      <div class="flex-1 space-y-5 overflow-y-auto p-4">
        <section>
          <h3 class="panel-title mb-1">What the rule saw <span class="normal-case text-ink-500">(hypothesis)</span></h3>
          <p class="leading-relaxed text-ink-200">{{ d.explanation }}</p>
          <div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-400">
            <span>Rule <span class="mono text-ink-300">{{ d.rule_id }}</span> ({{ d.source }})</span>
            <span>Confidence {{ d.confidence }}/100</span>
            <span>{{ formatNumber(d.event_count) }} events</span>
            <span>{{ formatDateTime(d.first_seen) }} → {{ formatDateTime(d.last_seen) }}</span>
          </div>
          <div v-if="d.attack.length" class="mt-2 flex flex-wrap gap-1">
            <a v-for="t in d.attack" :key="t.id" :href="t.url" target="_blank" rel="noopener noreferrer"
              class="rounded bg-ink-800 px-1.5 py-0.5 text-xs text-ink-200 hover:bg-ink-700" :title="t.tactic">
              <span class="mono">{{ t.id }}</span> {{ t.name }}
            </a>
          </div>
        </section>

        <section class="flex flex-wrap gap-2">
          <button class="btn-primary !py-1 text-xs" @click="showEvents"><AppIcon name="traffic" /> Show supporting events</button>
          <button v-if="d.uids.length" class="btn-ghost !py-1 text-xs" @click="packetsUid = d.uids[0]"><AppIcon name="packet" /> Packets of first event</button>
        </section>

        <section v-if="metrics.length || entities.length" class="grid gap-4 sm:grid-cols-2">
          <dl v-if="metrics.length" class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <template v-for="[k, v] in metrics" :key="k"><dt class="text-ink-400">{{ k }}</dt><dd class="mono text-ink-200">{{ v }}</dd></template>
          </dl>
          <dl v-if="entities.length" class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <template v-for="[k, v] in entities" :key="k"><dt class="text-ink-400">{{ k }}</dt><dd class="mono break-all text-ink-200">{{ fmt(v) }}</dd></template>
          </dl>
        </section>

        <section v-if="d.uids.length">
          <h3 class="panel-title mb-1">Supporting Zeek uids</h3>
          <div class="flex flex-wrap gap-1">
            <button v-for="u in d.uids.slice(0, 24)" :key="u" class="mono rounded bg-ink-800 px-1.5 py-0.5 text-xs text-accent-400 hover:bg-ink-700"
              title="Show packets for this connection" @click="packetsUid = u">{{ u }}</button>
            <span v-if="d.uids.length > 24" class="text-xs text-ink-500">+{{ d.uids.length - 24 }} more</span>
          </div>
        </section>

        <section v-if="d.recommendations.length">
          <h3 class="panel-title mb-1">Suggested next steps</h3>
          <ul class="list-disc space-y-1 pl-5 text-ink-300">
            <li v-for="r in d.recommendations" :key="r">{{ r }}</li>
          </ul>
        </section>

        <section class="rounded-md border border-ink-700 p-3">
          <h3 class="panel-title mb-2">Analyst verdict <span class="normal-case text-ink-500">(conclusion)</span></h3>
          <ErrorBanner :message="error" />
          <div class="grid gap-3 sm:grid-cols-[180px_1fr]">
            <div>
              <label class="label" for="triage-status">Status</label>
              <select id="triage-status" v-model="status" class="input" :disabled="!canEdit">
                <option v-for="(label, key) in TRIAGE_LABELS" :key="key" :value="key">{{ label }}</option>
              </select>
            </div>
            <div>
              <label class="label" for="triage-note">Reasoning</label>
              <textarea id="triage-note" v-model="note" class="input min-h-[80px]" :disabled="!canEdit"
                placeholder="What did you check, and what does it show?" />
            </div>
          </div>
          <div class="mt-2 flex items-center justify-between">
            <span class="text-xs text-ink-500">{{ d.triaged_by ? `Last triaged by ${d.triaged_by}, ${formatDateTime(d.triaged_at)}` : "Not triaged yet" }}</span>
            <button v-if="canEdit" class="btn-primary !py-1" :disabled="saving" @click="save">Save verdict</button>
          </div>
        </section>

        <section class="rounded-md border border-ink-700 p-3">
          <div class="flex items-center justify-between">
            <h3 class="panel-title">Suppression / allowlist</h3>
            <button v-if="canEdit && !d.suppressed && !suppressOpen" class="btn-ghost !py-0.5 text-xs" @click="suppressOpen = true">Suppress similar…</button>
          </div>
          <p v-if="d.suppressed && d.suppression" class="mt-2 text-xs text-ink-300">
            Hidden by suppression #{{ d.suppression.id }} ({{ d.suppression.case_number ?? "global" }}) from {{ d.suppression.created_by }}:
            “{{ d.suppression.reason }}”. Revoke it on the Allowlist page.
          </p>
          <div v-else-if="suppressOpen" class="mt-2 space-y-2">
            <div class="grid gap-2 sm:grid-cols-2">
              <div>
                <label class="label" for="sup-match">Match</label>
                <select id="sup-match" v-model="sup.match" class="input">
                  <option v-if="d.src_ip" value="src_ip">Source {{ d.src_ip }}</option>
                  <option v-if="d.dst_ip" value="dst_ip">Destination {{ d.dst_ip }}</option>
                  <option v-if="domain" value="domain">Domain {{ domain }}</option>
                  <option value="rule">Whole rule in this case</option>
                </select>
              </div>
              <div>
                <label class="label" for="sup-days">Expires after (days, blank = never)</label>
                <input id="sup-days" v-model="sup.days" class="input" type="number" min="1" />
              </div>
            </div>
            <label class="flex items-center gap-2 text-xs text-ink-300"><input v-model="sup.ruleOnly" type="checkbox" :disabled="sup.match === 'rule'" /> Only for rule {{ d.rule_id }} (otherwise: allowlist for every rule)</label>
            <label v-if="auth.isAdmin || auth.user?.role === 'lead'" class="flex items-center gap-2 text-xs text-ink-300"><input v-model="sup.global" type="checkbox" :disabled="sup.match === 'rule'" /> Apply to all investigations (global)</label>
            <textarea v-model="sup.reason" class="input" placeholder="Why is this expected? (shown wherever it hides a detection)" />
            <div class="flex justify-end gap-2">
              <button class="btn-ghost !py-1" @click="suppressOpen = false">Cancel</button>
              <button class="btn-primary !py-1" :disabled="!sup.reason.trim()" @click="suppress">Create suppression</button>
            </div>
          </div>
          <p v-else class="mt-1 text-xs text-ink-500">Suppress recurring benign activity (scanners, update servers) so it stops raising detections.</p>
        </section>
      </div>
    </aside>
    <PacketViewer v-if="packetsUid" :evidence="d.evidence" :uid="packetsUid" initial="stream" @close="packetsUid = null" />
  </div>
</template>
