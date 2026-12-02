# deedbook-sdk (Python)

Kit d'intégration côté application. Couche mince au-dessus de l'API du moteur : propagation de l'identifiant de corrélation, envoi par lots, file locale en cas de panne, masquage des champs sensibles.

## Prérequis

Enregistre l'application côté serveur avant d'émettre des événements :

```bash
deedbook project add mon-application
```

## Contrat

- **Client synchrone et asynchrone** : utilise `AuditClient` pour le code synchrone et `AsyncAuditClient` (`async with AsyncAuditClient(...)` / `await client.emit(...)`) pour les applications ASGI (FastAPI, Starlette).
- **Zéro plantage hôte** : aucune exception ne remonte vers l'application.
- **Rejets permanents (`400`, `401`, `403`, `422`)** : `401/403` signifie que les événements du lot sont perdus, corrige la configuration (`api_token`, `app_name`). Ces lots ne restent pas bloqués dans le buffer.
- **Erreurs temporaires (`408`, `429`, `5xx`, réseau)** : les événements restent en file (bornée par `max_buffer_events`) pour réessai.
- **Observabilité des pertes** : `client.dropped_events` expose le nombre d'événements abandonnés, et le callback optionnel `on_drop(events, reason)` est appelé à chaque abandon.

L'interface HTTP du moteur reste le contrat de référence : un script peut l'appeler directement sans ce SDK.
