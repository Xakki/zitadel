# Identity provider artwork

The Console, Login V2 (`apps/login/public/idp/`), and legacy Login
(`internal/api/ui/login/static/resources/images/idp/`) ship local copies of this
artwork. These sources identify the icon artwork, not certification of the complete
login buttons.

## Yandex ID

- Source: the rounded icon-only variant in the [official Yandex ID button design guide](https://yandex.ru/dev/id/doc/ru/codes/buttons-design.md).
- [Pinned SVG from the guide](https://cdn-viewer.diplodoc.com/docs-assets/dev-id/rev/r21919855/ru/_assets/buttons/login-with-yandex-8-1.svg), copied byte for byte. The guide prohibits adjusting its artwork.
- SVG SHA-256: `2d75a370534baae2bcd44179fa97d66717ce15a801301d1db1ed3a9c5b0eb06c`.

## VK ID

- Source: [`const logoSvg` in the official VK ID Web SDK](https://github.com/VKCOM/vkid-web-sdk/blob/8ff76cfe59ea72e370c4c6c3b40712ecfd43aadd/src/widgets/oneTap/template.ts).
- The `<svg>` subtree is unchanged, including the white background and the pinned
  source's `#0077FF` glyph fill.
- SVG SHA-256: `81b076e3426e79e4bdcc3d82afefe399f0f6b53a99f39edf998590c635bbe5b4`.
- [MIT license at the same revision](https://github.com/VKCOM/vkid-web-sdk/blob/8ff76cfe59ea72e370c4c6c3b40712ecfd43aadd/LICENSE):

```text
Copyright © 2023 V Kontakte LLC
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```
