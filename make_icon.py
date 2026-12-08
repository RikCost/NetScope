"""Рисует значок приложения netscope.ico (нужен Pillow). Запускается вручную, результат хранится в проекте."""

from pathlib import Path

from PIL import Image, ImageDraw

BG, PANEL, TEAL, BLUE = (15, 23, 34), (23, 35, 51), (101, 228, 203), (128, 188, 255)


def draw(size):
    scale = 4
    big = size * scale
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    canvas = ImageDraw.Draw(image)
    canvas.rounded_rectangle((0, 0, big - 1, big - 1), radius=big // 5, fill=BG)
    center = big / 2
    for fraction, color, width in ((0.40, BLUE, 0.035), (0.27, TEAL, 0.035), (0.13, TEAL, 0.0)):
        radius = big * fraction
        box = (center - radius, center - radius, center + radius, center + radius)
        if width:
            canvas.ellipse(box, outline=color, width=max(scale, int(big * width)))
        else:
            canvas.ellipse(box, fill=color)
    canvas.pieslice((center - big * 0.40, center - big * 0.40, center + big * 0.40, center + big * 0.40),
                    start=-60, end=-15, fill=(*TEAL, 110))
    return image.resize((size, size), Image.LANCZOS)


def main():
    sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
    images = [draw(size) for size in sizes]
    target = Path(__file__).with_name("netscope.ico")
    images[-1].save(target, sizes=[(size, size) for size in sizes], append_images=images[:-1])
    print(target)


if __name__ == "__main__":
    main()
