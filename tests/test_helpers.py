"""Тесты хелперов: midsld, fake_sni, make_fake"""

import unittest
from unittest.mock import patch

import bypass as bypass_mod
from bypass import DpiBypass


def _assert_valid_domain(test: unittest.TestCase, rep: bytes):
    """Проверяет, что rep — валидное доменное имя из a-z/0-9/точек."""
    test.assertIsNotNone(rep)
    test.assertNotIn(b"..", rep)
    test.assertFalse(rep.startswith(b"."))
    test.assertFalse(rep.endswith(b"."))
    for label in rep.split(b"."):
        test.assertTrue(label, rep)
        for c in label:
            test.assertTrue(
                97 <= c <= 122 or 48 <= c <= 57,
                f"bad char {c!r} in {rep!r}",
            )


class TestMidsld(unittest.TestCase):

    def test_simple(self):
        self.assertEqual(DpiBypass._midsld_offset(b"example.com"), 3)

    def test_www(self):
        self.assertEqual(DpiBypass._midsld_offset(b"www.example.com"), 7)

    def test_too_short(self):
        self.assertIsNone(DpiBypass._midsld_offset(b"ab"))

    def test_single_char_sld(self):
        self.assertIsNone(DpiBypass._midsld_offset(b"a.com"))

    def test_no_dots(self):
        self.assertEqual(DpiBypass._midsld_offset(b"abcdef"), 3)


class TestFakeSni(unittest.TestCase):

    def test_length_preserved(self):
        """Длина результата ВСЕГДА точно равна n — критично для подмены байтов."""
        for tld in (b"ru", b"com", b"net", b"org"):
            for n in range(5, 41):
                rep = DpiBypass._fake_sni(n, tld)
                self.assertIsNotNone(rep, (n, tld))
                self.assertEqual(len(rep), n, (n, tld, rep))

    def test_valid_charset(self):
        """Результат — валидное доменное имя (a-z, 0-9, точки)."""
        for n in (5, 9, 11, 15, 20, 30):
            rep = DpiBypass._fake_sni(n, b"com")
            _assert_valid_domain(self, rep)

    def test_random_label_not_repeating(self):
        """Фолбэк-метки не повторяются (при пустом _FAKE_POPULAR)."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            reps = [DpiBypass._fake_sni(20, b"com") for _ in range(5)]
        self.assertGreater(len(set(reps)), 1)

    def test_not_all_a(self):
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            reps = [DpiBypass._fake_sni(20, b"com") for _ in range(20)]
        all_a = [r for r in reps if r.rpartition(b".")[0] == b"a" * 16]
        self.assertEqual(all_a, [])

    def test_too_short_for_ru(self):
        self.assertIsNone(DpiBypass._fake_sni(0, b"ru"))
        self.assertIsNone(DpiBypass._fake_sni(3, b"ru"))

    def test_too_short_for_com(self):
        self.assertIsNone(DpiBypass._fake_sni(4, b"com"))
        self.assertIsNone(DpiBypass._fake_sni(3, b"com"))

    def test_min_length_boundaries_with_fallback(self):
        """Границы именно фолбэка: при пустом _FAKE_POPULAR работает tld."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            rep = DpiBypass._fake_sni(4, b"ru")
            self.assertIsNotNone(rep)
            self.assertEqual(len(rep), 4)
            self.assertTrue(rep.endswith(b".ru"))

            self.assertIsNone(DpiBypass._fake_sni(3, b"ru"))

            rep = DpiBypass._fake_sni(5, b"com")
            self.assertIsNotNone(rep)
            self.assertEqual(len(rep), 5)
            self.assertTrue(rep.endswith(b".com"))

            self.assertIsNone(DpiBypass._fake_sni(4, b"com"))

    def test_exact_popular_used(self):
        """Шаг 1: при точном совпадении длины берётся популярный домен."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", (b"alpha.com",)):
            rep = DpiBypass._fake_sni(9, b"com", exclude=b"other.com")
        self.assertEqual(rep, b"alpha.com")

    def test_exact_popular_excluded(self):
        """Шаг 1 не должен вернуть сам exclude; уходит на фолбэк."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", (b"alpha.com",)):
            for _ in range(20):
                rep = DpiBypass._fake_sni(9, b"com", exclude=b"alpha.com")
                self.assertEqual(len(rep), 9)
                self.assertNotEqual(rep.lower(), b"alpha.com")
                self.assertTrue(rep.endswith(b".com"))

    def test_subdomain_used(self):
        """Шаг 2: длинное имя получает поддомен популярного домена."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", (b"example.com",)):
            rep = DpiBypass._fake_sni(20, b"com", exclude=b"real.com")
        self.assertEqual(len(rep), 20)
        self.assertTrue(rep.endswith(b".example.com"))
        label = rep.split(b".", 1)[0]
        self.assertEqual(len(label), 8)
        self.assertTrue(97 <= label[0] <= 122)
        for c in label[1:]:
            self.assertTrue(97 <= c <= 122 or 48 <= c <= 57)

    def test_subdomain_skips_real_suffix(self):
        """База, являющаяся суффиксом реального домена, не используется."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", (b"example.com",)):
            rep = DpiBypass._fake_sni(
                15, b"com", exclude=b"sub.example.com")
        self.assertEqual(len(rep), 15)
        self.assertTrue(rep.endswith(b".com"))
        self.assertFalse(rep.endswith(b".example.com"))

    def test_fallback_uses_tld(self):
        """Шаг 3: при пустом _FAKE_POPULAR — случайная метка + tld."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            rep = DpiBypass._fake_sni(20, b"ru", exclude=b"real.com")
        self.assertEqual(len(rep), 20)
        self.assertTrue(rep.endswith(b".ru"))
        label = rep[:-3]
        self.assertTrue(all(97 <= c <= 122 for c in label), label)


class TestMakeFake(unittest.TestCase):

    def test_preserves_length(self):
        host = b"example.com"
        payload = b"AAA" + host + b"BBB"
        fake = DpiBypass._make_fake(payload, 3, host, b"com")
        self.assertIsNotNone(fake)
        self.assertEqual(len(fake), len(payload))

    def test_prefix_suffix_untouched(self):
        host = b"example.com"
        payload = b"AAA" + host + b"BBB"
        fake = DpiBypass._make_fake(payload, 3, host, b"com")
        self.assertEqual(fake[:3], b"AAA")
        self.assertEqual(fake[3 + 11:], b"BBB")

    def test_sni_replaced(self):
        host = b"example.com"
        payload = b"AAA" + host + b"BBB"
        fake = DpiBypass._make_fake(payload, 3, host, b"com")
        self.assertNotEqual(fake[3:14], host)

    def test_sni_is_random_com(self):
        host = b"example.com"
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            fake = DpiBypass._make_fake(host, 0, host, b"com")
        self.assertEqual(len(fake), 11)
        self.assertTrue(fake.endswith(b".com"))
        self.assertNotEqual(fake, host)

    def test_sni_is_random_ru(self):
        host = b"example.com"
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            fake = DpiBypass._make_fake(host, 0, host, b"ru")
        self.assertEqual(len(fake), 11)
        self.assertTrue(fake.endswith(b".ru"))
        self.assertNotEqual(fake, host)

    def test_too_short_returns_none(self):
        host = b"t.me"
        payload = host
        self.assertIsNone(DpiBypass._make_fake(payload, 0, host, b"com"))
        fake = DpiBypass._make_fake(payload, 0, host, b"ru")
        self.assertIsNotNone(fake)
        self.assertEqual(len(fake), 4)
        self.assertTrue(fake.endswith(b".ru"))


class TestNoRealDomainInFake(unittest.TestCase):
    """Регрессия: реальные домены не должны попадать в фейк."""

    def test_yandex_ru_not_used_as_fake(self):
        fake = DpiBypass._make_fake(
            b"www.yandex.ru", 0, b"www.yandex.ru", b"com")
        self.assertNotEqual(fake, b"www.yandex.ru")
        self.assertEqual(len(fake), 13)
        _assert_valid_domain(self, fake)

    def test_yandex_ru_with_ru_tld_fallback(self):
        with patch.object(bypass_mod, "_FAKE_POPULAR", ()):
            fake = DpiBypass._make_fake(
                b"www.yandex.ru", 0, b"www.yandex.ru", b"ru")
        self.assertNotEqual(fake, b"www.yandex.ru")
        self.assertEqual(len(fake), 13)
        self.assertTrue(fake.endswith(b".ru"))

    def test_fake_never_matches_real(self):
        for host in (b"discord.com", b"www.youtube.com", b"x.com",
                    b"github.com", b"api.telegram.org",
                    b"www.yandex.ru"):
            for _ in range(200):
                fake = DpiBypass._make_fake(host, 0, host, b"com")
                if fake is not None:
                    self.assertNotEqual(
                        fake.lower(), host.lower(),
                        f"collision with {host!r}")

    def test_exclude_guarantees_difference(self):
        for c in range(ord('a'), ord('z') + 1):
            host = bytes([c]) + b".com"
            for _ in range(50):
                rep = DpiBypass._fake_sni(5, b"com", exclude=host)
                self.assertIsNotNone(rep)
                self.assertNotEqual(rep.lower(), host.lower(),
                                    f"exclude failed for {host!r}")

    def test_popular_self_excluded(self):
        """Если реальный домен есть в популярных — он не вернётся как фейк."""
        with patch.object(bypass_mod, "_FAKE_POPULAR", (b"ya.ru", b"ok.ru")):
            for _ in range(50):
                rep = DpiBypass._fake_sni(5, b"com", exclude=b"ya.ru")
                self.assertEqual(len(rep), 5)
                self.assertNotEqual(rep.lower(), b"ya.ru")

    def test_fake_structure(self):
        for host in (b"discord.com", b"www.youtube.com",
                    b"api.telegram.org", b"www.yandex.ru"):
            fake = DpiBypass._make_fake(host, 0, host, b"com")
            if fake is not None:
                self.assertEqual(len(fake), len(host))
                _assert_valid_domain(self, fake)


if __name__ == "__main__":
    unittest.main()
