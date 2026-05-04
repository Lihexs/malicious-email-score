function buildHomeCard(backendUrl) {
  const section = CardService.newCardSection();

  section.addWidget(
    CardService.newTextParagraph().setText(
      backendUrl
        ? 'Open an email to analyze it.'
        : 'Set Script Property BACKEND_BASE_URL to your ngrok or deployed backend URL.',
    ),
  );

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Malicious Email Scorer'))
    .addSection(section)
    .build();
}

function buildResultCard(result) {
  const header = CardService.newCardHeader()
    .setTitle(`${formatVerdict(result.verdict)} - ${result.score}/100`)
    .setSubtitle(`Confidence: ${result.confidence}`);

  const reasons = (result.top_reasons || [])
    .slice(0, 4)
    .map((reason) => `• ${escapeHtml(reason)}`)
    .join('<br>');

  const breakdown = Object.keys(result.breakdown || {})
    .map(
      (key) =>
        `${escapeHtml(formatBreakdownLabel(key))}: ${result.breakdown[key]}`,
    )
    .join('<br>');

  const evidence = (result.evidence || [])
    .slice(0, 5)
    .map((item) => `• ${escapeHtml(item.message)}`)
    .join('<br>');

  const builder = CardService.newCardBuilder()
    .setHeader(header)
    .addSection(
      CardService.newCardSection()
        .addWidget(
          CardService.newTextParagraph().setText(escapeHtml(result.summary)),
        )
        .addWidget(
          CardService.newTextParagraph().setText(
            reasons || 'No major reasons found.',
          ),
        ),
    );

  const journeySection = buildLinkJourneySection(result.link_journeys || []);
  if (journeySection) {
    builder.addSection(journeySection);
  }

  return builder
    .addSection(
      CardService.newCardSection()
        .setHeader('Breakdown')
        .addWidget(
          CardService.newTextParagraph().setText(
            breakdown || 'No scored signals.',
          ),
        ),
    )
    .addSection(
      CardService.newCardSection()
        .setHeader('Evidence')
        .addWidget(
          CardService.newTextParagraph().setText(
            evidence || 'No detailed evidence.',
          ),
        ),
    )
    .build();
}

function buildLinkJourneySection(journeys) {
  const visibleJourneys = (journeys || []).slice(0, 3);
  if (!visibleJourneys.length) {
    return null;
  }

  const section = CardService.newCardSection().setHeader('Link journey');
  visibleJourneys.forEach((journey) => {
    section.addWidget(
      CardService.newTextParagraph().setText(formatLinkJourney(journey)),
    );
  });
  return section;
}

function formatLinkJourney(journey) {
  const lines = [];
  const senderDomain = journey.sender_domain || 'Unknown sender';
  lines.push(`<b>${escapeHtml(senderDomain)} email</b>`);

  getJourneyHops(journey).forEach((hop) => {
    lines.push('&darr;');
    lines.push(escapeHtml(formatJourneyHop(hop)));
  });

  const signals = formatJourneySignals(journey);
  if (signals.length) {
    lines.push('');
    signals.forEach((signal) => lines.push(escapeHtml(signal)));
  }

  if (journey.finding) {
    lines.push('');
    lines.push(`<b>Finding:</b> ${escapeHtml(journey.finding)}`);
  }

  return lines.join('<br>');
}

function getJourneyHops(journey) {
  if (journey.hops && journey.hops.length) {
    return journey.hops;
  }

  return [
    {
      url: journey.original_url,
      domain: journey.original_domain,
      status_code: null,
    },
    {
      url: journey.final_url,
      domain: journey.final_domain,
      status_code: null,
    },
  ];
}

function formatJourneyHop(hop) {
  const url = shortDisplayUrl(hop.url || hop.domain || 'Unknown URL');
  return hop.status_code ? `${url} (${hop.status_code})` : url;
}

function formatJourneySignals(journey) {
  const signals = [];
  if (journey.password_form_detected) {
    signals.push('Final page contains password form');
  }
  if (journey.https_to_http) {
    signals.push('Redirect downgrades HTTPS to HTTP');
  }
  if (journey.brand_domain_mismatches && journey.brand_domain_mismatches.length) {
    signals.push(
      `Mentions ${journey.brand_domain_mismatches.join(', ')} on unrelated domain`,
    );
  }
  if (journey.anti_bot_signals && journey.anti_bot_signals.length) {
    signals.push(
      `Anti-bot page detected: ${journey.anti_bot_signals.join(', ')} (weak signal)`,
    );
  }
  return signals;
}

function shortDisplayUrl(value) {
  const text = String(value || '');
  if (text.length <= 90) {
    return text;
  }

  return `${text.slice(0, 45)}...${text.slice(-35)}`;
}

function buildErrorCard(error) {
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle('Analysis failed'))
    .addSection(
      CardService.newCardSection().addWidget(
        CardService.newTextParagraph().setText(escapeHtml(shortError(error))),
      ),
    )
    .build();
}

function formatVerdict(verdict) {
  const labels = {
    likely_safe: 'Likely safe',
    suspicious: 'Suspicious',
    likely_malicious: 'Likely malicious',
    malicious: 'Malicious',
  };
  return labels[verdict] || verdict;
}

function formatBreakdownLabel(key) {
  const labels = {
    sender_authentication: 'Sender',
    url_reputation: 'URLs',
    text_signals: 'Text',
    attachments: 'Attachments',
  };
  return labels[key] || key;
}

function shortError(error) {
  return error && error.message ? error.message : String(error || 'Unknown error.');
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
