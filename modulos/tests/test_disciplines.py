# Testes do agrupamento por disciplinas (Cyber, 2026-12-27).
import unittest

from ori_modules.registry import (
    DISCIPLINES, REGISTRY, discipline_of, list_disciplines, modules_of_discipline,
)


class TestDisciplines(unittest.TestCase):
    def test_oito_disciplinas(self):
        self.assertEqual(len(list_disciplines()), 8)

    def test_todo_modulo_em_exatamente_uma_disciplina(self):
        vistos = []
        for modules in DISCIPLINES.values():
            vistos.extend(modules)
        self.assertEqual(sorted(vistos), sorted(REGISTRY.keys()))
        self.assertEqual(len(vistos), len(set(vistos)))

    def test_discipline_of(self):
        self.assertEqual(discipline_of("vuln-scanner"), "vulnerabilidades")
        self.assertEqual(discipline_of("grc"), "governanca-grc")
        with self.assertRaises(KeyError):
            discipline_of("modulo-inexistente")

    def test_modules_of_discipline(self):
        self.assertIn("cti-pro", modules_of_discipline("inteligencia-cti"))
        self.assertEqual(len(modules_of_discipline("plataforma")), 6)


if __name__ == "__main__":
    unittest.main()


from ori_modules.registry import DISCIPLINE_SECURITY, security_of_discipline


class TestDisciplineSecurity(unittest.TestCase):
    def test_toda_disciplina_tem_perfil(self):
        self.assertEqual(sorted(DISCIPLINE_SECURITY), sorted(DISCIPLINES))

    def test_toda_disciplina_tem_salvaguardas(self):
        for disc, perfil in DISCIPLINE_SECURITY.items():
            self.assertTrue(perfil["salvaguardas"], disc)

    def test_so_plataforma_tem_privilegio_de_sistema(self):
        sistema = [d for d, p in DISCIPLINE_SECURITY.items() if p["privilegio"] == "sistema"]
        self.assertEqual(sistema, ["plataforma"])

    def test_resposta_exige_confirmacao_para_destrutiva(self):
        perfil = security_of_discipline("resposta-automacao")
        self.assertIn("destrutiva-com-confirmacao-e-auditoria", perfil["salvaguardas"])
        self.assertIn("dry-run-padrao", perfil["salvaguardas"])
