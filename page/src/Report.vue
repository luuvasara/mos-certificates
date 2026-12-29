<!-- What a check found, and the button that acts on it. -->
<template>
  <div v-if="report" class="mt-3" aria-live="polite">
    <v-alert v-if="done" type="success" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">{{ done }}</span></v-alert>
    <v-alert v-for="e in report.errors" :key="e" type="error" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">{{ e }}</span></v-alert>
    <v-alert v-for="w in report.warnings" :key="w" type="warning" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">{{ w }}</span></v-alert>
    <div v-for="n in report.notes" :key="n" class="mb-1">{{ n }}</div>
    <div v-if="report.leaf" class="text-break mb-2">
      <div>Names: {{ report.leaf.names.join(', ') }}</div>
      <div>Issued by {{ report.leaf.issuer }}, {{ report.leaf.key_type }}, ends {{ ends(report.leaf).text }}</div>
    </div>
    <template v-if="!done && verdict(report) !== 'refused'">
      <v-btn :color="verdict(report) === 'confirm' ? 'warning' : 'primary'" :variant="verdict(report) === 'confirm' ? 'outlined' : 'elevated'"
        :loading="busy" :disabled="waiting" @click="$emit('use', verdict(report) === 'confirm')">
        <template v-if="verdict(report) === 'confirm'"><v-icon start icon="mdi-alert-circle" /><span class="text-high-emphasis">Use it anyway</span></template>
        <template v-else>Use this certificate</template>
      </v-btn>
      <div class="text-caption mt-1">The present one is kept. If the page does not show the new one afterwards, the old one is put back.</div>
    </template>
  </div>
</template>

<script setup>
import { ends, verdict } from './view.js';

defineProps({ report: Object, done: String, busy: Boolean, waiting: Boolean });
defineEmits(['use']);
</script>
