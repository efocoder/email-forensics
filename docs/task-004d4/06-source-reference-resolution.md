# Source-reference resolution

The existing reference resolver validates stored reference IDs against the selected investigation and immutable SHA-256. It resolves only registered references and accepts no browser file paths. Original exact ranges retain end-exclusive byte offsets; logical references remain broader.

Decoded body ranges are validated in the frontend against the exact body representation ID and UTF-8 byte boundaries, then converted for display. The API exposes source precision and original supporting ranges on contextual observations and finding artefacts. A general backend API that resolves arbitrary representation/range pairs with bounds validation is not implemented. No cross-session representation lookup is exposed.
