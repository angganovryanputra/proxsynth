/**
 * Proxsynth - Attack Hypothesis Ledger & Agent Working Memory (P3)
 * Provides real-time visibility into the AI Agent's hypothesis testing lifecycle:
 * PLANNED -> TESTING -> CONFIRMED -> DISPROVEN -> BLOCKED
 */

window.HypothesesModule = {
  data() {
    return {
      hypothesesList: [],
      hypothesisAgenda: {
        total_hypotheses: 0,
        planned_count: 0,
        in_progress_count: 0,
        confirmed_count: 0,
        disproven_count: 0,
        blocked_count: 0,
        untested_agenda: []
      },
      hypothesisFilterStatus: 'ALL',
      hypothesisSearchQuery: '',
      isLoadingHypotheses: false,
      showNewHypothesisModal: false,
      isSubmittingHypothesis: false,
      newHypothesisForm: {
        target: '',
        vuln_type: 'BOLA',
        hypothesis: '',
        status: 'PLANNED',
        evidence_notes: '',
        agent_id: 'human_operator'
      },
      selectedHypothesisDetail: null
    };
  },

  methods: {
    async fetchHypotheses() {
      this.isLoadingHypotheses = true;
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'all');
      try {
        const [hypResp, agendaResp] = await Promise.all([
          fetch(`/api/hypotheses?project=${encodeURIComponent(proj)}`),
          fetch(`/api/hypotheses/agenda?project=${encodeURIComponent(proj)}`)
        ]);

        if (hypResp.ok) {
          const hypData = await hypResp.json();
          this.hypothesesList = hypData.hypotheses || [];
        }

        if (agendaResp.ok) {
          this.hypothesisAgenda = await agendaResp.json();
        }

        this.$nextTick(() => {
          if (window.lucide) lucide.createIcons();
        });
      } catch (err) {
        console.error('Failed to fetch hypotheses ledger:', err);
      } finally {
        this.isLoadingHypotheses = false;
      }
    },

    async createHypothesisFromUI() {
      if (!this.newHypothesisForm.target.trim() || !this.newHypothesisForm.hypothesis.trim()) {
        window.proxsynthUi.toast('Fill in the target and the hypothesis', '', 'error');
        return;
      }

      let proj = this.selectedProject;
      if (!proj || proj === 'ALL') {
        proj = await this.resolveConcreteProject('Which project is this hypothesis for?');
        if (!proj) return;
      }

      this.isSubmittingHypothesis = true;

      try {
        const resp = await fetch('/api/hypotheses', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            project: proj,
            target: this.newHypothesisForm.target.trim(),
            vuln_type: this.newHypothesisForm.vuln_type,
            hypothesis: this.newHypothesisForm.hypothesis.trim(),
            status: this.newHypothesisForm.status,
            evidence_notes: this.newHypothesisForm.evidence_notes.trim(),
            agent_id: this.newHypothesisForm.agent_id || 'human_operator'
          })
        });

        if (resp.ok) {
          const created = await resp.json();
          this.showNewHypothesisModal = false;
          this.newHypothesisForm = {
            target: '',
            vuln_type: 'BOLA',
            hypothesis: '',
            status: 'PLANNED',
            evidence_notes: '',
            agent_id: 'human_operator'
          };
          this.showToast({
            title: 'Hypothesis added',
            message: created.target
          });
          await this.fetchHypotheses();
        } else {
          const err = await resp.text();
          window.proxsynthUi.toast('The hypothesis was not saved', err, 'error');
        }
      } catch (err) {
        window.proxsynthUi.toast('The hypothesis was not saved', String(err), 'error');
      } finally {
        this.isSubmittingHypothesis = false;
      }
    },

    async updateHypothesisStatusUI(hypId, newStatus, evidenceNotes = '') {
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'default');
      try {
        const payload = { status: newStatus };
        if (evidenceNotes) payload.evidence_notes = evidenceNotes;

        const resp = await fetch(`/api/hypotheses/${hypId}?project=${encodeURIComponent(proj)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        if (resp.ok) {
          const updated = await resp.json();
          this.showToast({
            title: `Hypothesis #${hypId} is now ${newStatus.toLowerCase()}`
          });
          await this.fetchHypotheses();
        } else {
          const err = await resp.text();
          window.proxsynthUi.toast('The status was not saved', err, 'error');
        }
      } catch (err) {
        window.proxsynthUi.toast('The status was not saved', String(err), 'error');
      }
    },

    async deleteHypothesisUI(hypId) {
      if (!await window.proxsynthUi.confirmDialog({ title: `Delete hypothesis #${hypId}?`, message: 'The agent no longer sees it.', confirmText: 'Delete', danger: true })) return;
      const proj = this.selectedProject === 'ALL' ? 'all' : (this.selectedProject || 'default');

      try {
        const resp = await fetch(`/api/hypotheses/${hypId}?project=${encodeURIComponent(proj)}`, {
          method: 'DELETE'
        });

        if (resp.ok) {
          this.showToast({
            title: `Hypothesis #${hypId} deleted`
          });
          if (this.selectedHypothesisDetail && this.selectedHypothesisDetail.id === hypId) {
            this.selectedHypothesisDetail = null;
          }
          await this.fetchHypotheses();
        }
      } catch (err) {
        window.proxsynthUi.toast('The hypothesis was not deleted', String(err), 'error');
      }
    },

    handleHypothesisWsEvent(msg) {
      const currentProj = this.selectedProject || 'default';
      const eventProj = msg.project || (msg.hypothesis && msg.hypothesis.project);

      if (currentProj !== 'ALL' && eventProj && eventProj !== currentProj) {
        return;
      }

      if (msg.type === 'HYPOTHESIS_CREATED' && msg.hypothesis) {
        const hyp = msg.hypothesis;
        const existingIdx = this.hypothesesList.findIndex(h => h.id === hyp.id);
        if (existingIdx === -1) {
          this.hypothesesList.unshift(hyp);
        } else {
          this.hypothesesList.splice(existingIdx, 1, hyp);
        }
        this.showToast({
          title: 'New hypothesis from the agent',
          message: `${window.proxsynthUi.humanStatus(hyp.vuln_type)}, ${hyp.target}`
        });
        this.fetchHypotheses();
      } else if (msg.type === 'HYPOTHESIS_UPDATED' && msg.hypothesis) {
        const hyp = msg.hypothesis;
        const idx = this.hypothesesList.findIndex(h => h.id === hyp.id);
        if (idx !== -1) {
          this.hypothesesList.splice(idx, 1, hyp);
        }
        if (hyp.status === 'CONFIRMED') {
          this.showToast({
            title: 'The agent confirmed a hypothesis',
            message: `${window.proxsynthUi.humanStatus(hyp.vuln_type)}, ${hyp.target}`
          });
        }
        this.fetchHypotheses();
      } else if (msg.type === 'HYPOTHESIS_DELETED') {
        this.hypothesesList = this.hypothesesList.filter(h => h.id !== msg.id);
        this.fetchHypotheses();
      }

      this.$nextTick(() => {
        if (window.lucide) lucide.createIcons();
      });
    },

    filteredHypotheses() {
      if (!this.hypothesesList) return [];
      let list = this.hypothesesList;

      if (this.hypothesisFilterStatus && this.hypothesisFilterStatus !== 'ALL') {
        list = list.filter(h => (h.status || '').toUpperCase() === this.hypothesisFilterStatus);
      }

      const q = (this.hypothesisSearchQuery || '').toLowerCase().trim();
      if (q) {
        list = list.filter(h => {
          return (h.target && h.target.toLowerCase().includes(q)) ||
            (h.vuln_type && h.vuln_type.toLowerCase().includes(q)) ||
            (h.hypothesis && h.hypothesis.toLowerCase().includes(q)) ||
            (h.evidence_notes && h.evidence_notes.toLowerCase().includes(q)) ||
            (h.agent_id && h.agent_id.toLowerCase().includes(q));
        });
      }

      return list;
    }
  }
};
