# DropSite — visual identity exploration

Three high-fidelity desktop concepts (1920 × 1080, editable SVG). Each one starts from a different idea of what DropSite *is*, so each has its own navigation model and visual language. They are not three colourways of one layout.

All three share the same fictional world, so you can compare them directly. Sol Ferreira's Friday evening includes a creative-coding server called Hexmill, an indie label community called Lowlight Records, and friends Mara and Ines. One file transfer goes directly between people, with no server in the middle.

| | Concept | One-line thesis | Signature element |
|---|---|---|---|
| A | **The Shelf** | Every server is a place someone built. | Servers stand on a shelf as book spines, each in its owners' colour and typeface |
| B | **Atlas** | The internet is somewhere you go. | A dusk map. Light shows where people are tonight, and fog hides places your friends know that you haven't visited |
| C | **Open House** | People before places. | Each friend is a door they decorate themselves. Open, ajar or closed is their presence, and the old nudge becomes a knock |

---

## A — The Shelf · `01-the-shelf.svg`

**Philosophy.** This is Hotline Connect grown up. DropSite itself stays quiet: cool linen greys, one ultramarine for selection and for *you*. That leaves room for the places to be loud. Each server owner chooses a spine colour and typeface, so the shelf reads like a record collection or a bookcase. You don't need to read a name to tell the servers apart. Inside a server, rooms, files and private conversations tile side by side on a "desk", the way people actually work across them on a Friday night.

- **Who it's for:** people who make and share things, run communities and move a lot of files.
- **Density:** high. There's a status bar, a file browser with real columns, timestamps in mono and compact message rows.
- **Nostalgia, handled lightly:** pixel-identicon user icons, each server's banner art, the house-rules note, and the Library as a first-class place.
- **How security shows up:** the server key match on the inside cover, the "Private — only you and Ines" strip, and "comes straight from Ines, never stored on a server". The status bar says how you're connected ("No relays in use").
- **Type:** Instrument Sans (UI) and Geist Mono (metadata). The spines use each server's own face: Silkscreen, Italiana, Young Serif, Big Shoulders, Gloock, Boldonse and Poiret One.
- **Palette:** `#E2E4E7` canvas · `#F5F6F7` panel · `#15171C` ink · `#2F45D6` ultramarine · `#2F7D55` verified green.

## B — Atlas · `02-atlas.svg`

**Philosophy.** You don't scroll a feed, you look at a map of the places you belong to. Islands are servers. Rooms are small lit points inside them. Light means people: a halo's size shows how many are there right now, so it's information, not decoration. Your friends appear as pins where they're hanging out, with the personal message they've set. Discovery happens at the edge of the map: places your friends go appear as fog until you visit. Picking a place opens a card with that server's own banner, what's happening, who's there and a **Walk in** button.

- **Who it's for:** people who want to wander into conversations, the MSN Chat and IRC instinct.
- **Density:** low and atmospheric on the map, with detail in the place card.
- **Presence and privacy:** a "Friends see me / Go quiet" switch sits next to your name. The card says plainly who will see you: "Strangers see you only once you speak." Mara's dashed trail from Night Bus shows that movement is visible to friends only if they allow it.
- **Type:** National Park (signage-style place names), Work Sans (UI) and DM Mono (times, grid references).
- **Palette:** `#0F2E37` dusk sea · `#2D5046` land · `#FFC266` lamplight · `#F2ECDD` bone · `#6F8D86` fog.

## C — Open House · `03-open-house.svg`

**Philosophy.** People come first, and identity means expression, not metrics. Each friend has a door with their own wallpaper. The door's state *is* their presence. **Open** means come on in, and you can see them in the doorway with light spilling onto the step. **Ajar** means busy, knock gently. **Closed** means away; they've taped a handwritten note to it. **Lights off** means they look offline, which you can't tell apart from actually being offline. The nudge comes back as a **knock**: you hear it once, gently. Your own profile is the same door, and you edit how it looks to others. There are no follower counts anywhere.

- **Who it's for:** friend groups. This is the MSN Messenger soul, the "who's on tonight?" feeling.
- **Density:** medium and warm. Handwritten personal messages, illustrated portraits and chat bubbles.
- **How security shows up:** "Just the two of you. Not even your servers can read this." The photo drop says "going straight to Mara".
- **Type:** Bricolage Grotesque (display and UI) and Nothing You Could Do (anything written in a person's own hand).
- **Palette:** `#2537C8` cobalt · `#FFFFFF` paper · `#14173D` ink · `#FFD966` butter (light, warmth) · `#FF5A36` tomato (knock) · friend wallpapers in their own colours.

---

## Working with the files

- **Editable:** all copy is live `<text>`, not outlines (about 450 text elements across the three files). Major regions are named groups (`shelf`, `server-cover`, `tile-library`, `place-card`, `door-mara`, …), and icons are shared `<symbol>`s.
- **Fonts:** every typeface is under the SIL Open Font License and included in `fonts/` with its licence. Browsers load them through `@font-face` relative to the SVG. **Figma, Illustrator and Inkscape ignore embedded `@font-face` rules**, so install the fonts in `fonts/` on your system before opening the SVGs in an editor. Otherwise the text falls back to a default face.
- **Previews:** `previews/*.png` were rendered from these exact SVGs in headless Chrome at 1920 × 1080.
- **Fiction:** all people, servers, records and messages are invented.
