# Privacy notice words (privacy-notice scanner)

`notice.json` holds the words the passive `privacy-notice` scanner (S4-03)
uses. Everything is lower case English; the file is untrusted input and is
validated before any request (`scanners/privacy_notice.py`,
`NoticeDataError`): fixed keys, 1–50 entries per list, 1–60 characters each.

- `policy_links.privacy` / `policy_links.cookie`: a link on the home page is a
  privacy (or cookie) policy link if its text contains one of `texts` as whole
  words, or its path contains one of `hrefs`. "Privacy & Cookies" counts as
  both.
- `contact_links`: the same for a contact page link.
- `content_signals`: whole words looked for in the visible text of a fetched
  policy page: `personal_data`, `rights`, `regulator` (the ICO) and `cookies`.

These are simple signals, not a legal review. Adding a word makes the check
less strict (more pages count as "found"); keep entries specific. Other
languages are not covered.

# First names (privacy-names scanner)

`first_names.txt` is the list of common first names (England and Wales) the
passive `privacy-names` scanner uses to recognise a person's name, one per
line, `#` comments, case ignored. It is validated before any request
(`scanners/privacy_names.py`, `NamesDataError`): letters, `'` and `-` only,
at most 40 characters per name, 5000 names and 64 KB.

## Source and licence

Office for National Statistics (ONS):

- "Baby names in England and Wales: from 1996", edition 1996 to 2025
  (`babynames1996to2025.xlsx`, released 9 July 2025),
  https://www.ons.gov.uk/peoplepopulationandcommunity/birthsdeathsandmarriages/livebirths/datasets/babynamesinenglandandwalesfrom1996
- "Top 100 baby names in England and Wales: historical data", edition 1904 to
  2024 (`historicalnames2024.xlsx`, released 31 July 2025),
  https://www.ons.gov.uk/peoplepopulationandcommunity/birthsdeathsandmarriages/livebirths/datasets/babynamesenglandandwalestop100babynameshistoricaldata

Contains public sector information licensed under the Open Government
Licence v3.0
(https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
Only the names are kept (no counts or ranks). The 565 names of the
hand-compiled Iceberg X Mercury Ward V1 seed list are merged in (except the
words left out below).

## How the list was made (2026-12-10)

1. Every name in the ten-yearly top 100 lists 1904 to 2024 (girls and boys),
   so older adults' names are covered.
2. The V1 seed list.
3. The names with the most registrations in 1996 to 2025 (girls and boys
   together), in that order, until the list has 5000 names (the last name
   taken had 228 registrations in those 30 years).

Names of one or two characters and names with characters other than letters,
`'` and `-` (for example `A.J.`) are skipped. ONS counts each spelling
separately, so spelling variants are separate lines. The ONS files are not in
the repository; the scanner never downloads anything. To refresh, download
the newest editions, repeat the steps by hand and keep the exclusions below.

## Left out on purpose

These are also common English words, places or brands. As the first word of
a capitalised pair ("Summer Sale", "Grace Church", "Rose Garden", "Hunter
Boots") they would be counted as a person's name. Adding one back gives false
alarms.

- Months and seasons: April, August, Autumn, Jan, June, May, Summer, Winter
- Virtues and religious words: Amen, Blessing, Bliss, Cherish, Christian,
  Destiny, Faith, Genesis, Glory, Grace, Harmony, Heaven, Hope, Joy, Justice,
  Liberty, Mercy, Miracle, Patience, Peace, Precious, Saint, Serenity, Soul,
  Trinity, Zion
- Plants and flowers: Blossom, Clover, Daisy, Fern, Hazel, Heather, Holly,
  Iris, Ivy, Jasmine, Lilac, Lily, Meadow, Olive, Poppy, Primrose, Rose,
  Rosemary, Saffron, Sage, Violet, Willow
- Gems and colours: Amber, Bleu, Blu, Blue, Coral, Crystal, Diamond, Ebony,
  Emerald, Gray, Jade, Jewel, Navy, Onyx, Opal, Pearl, Ruby, Sapphire,
  Scarlet
- Places: Asia, Aspen, Brooklyn, Cairo, Chelsea, Dallas, Denver, India, Kenya,
  London, Memphis, Milan, Nile, Paris, Rio, Rome, Sahara
- Brands: Acer, Armani, Bentley, Chanel, Dior, Harley, Kia, Lexus, Mercedes
- Nature, weather and animals: Aster, Atlas, Bay, Bear, Blaze, Brook, Cove,
  Ember, Forest, Fox, Lake, Nova, Ocean, Rain, Raven, Reef, River, Sky, Skye,
  Sol, Star, Storm, Tiger, Venus, Wolf, Wren, Zen
- Titles: Duke, King, Prince, Reign
- Everyday words: Ace, Alpha, Art, Ash, Baby, Bill, Bow, Buddy, Can, Cash,
  Chance, Chase, Che, Clay, Dusty, Eve, Grant, Honey, Hunter, Jazz, Kit, Mac,
  Maverick, Max, Misty, Pixie, Rocky, Rue, Scout, Spike, Sterling, Sunny, Will

Kept although they are also words, because the name use is far more common
on business pages and the second word still has to pass `NOT_SURNAME`: for
example Jack, Mark, Frank, Dean, Miles, Ray, Robin, Taylor, Mason, Carter,
Cooper, Parker, Harper, Bailey, Jordan, Sydney, Florence, Georgia, Victoria.

Address, company and common second words are in `NOT_SURNAME` in the scanner.
