"""Подготовить локальный контекст BuildKit. Без --stage выводится только план."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

CODE = Path(__file__).absolute().parents[1]
PROFILES = ("upgrade", "fastino", "balanced", "candidate", "release", "full", "focused")
GUARD_SHA = "70eeb4f17503a43b72ea628bb23f578a02fad1e6b178a45f50083e5f0f32e837"
# Точные версии списков. При смене ресурсов сначала проверить их состав.
BASE_SHA = "048f1408ce84c75b50a0b7bbdf825172b57476428bc7aaab6d7cbd540705d6f0"
EXTRA = {
    "56e2048d447419eb2bb522de31c5c22ddd90719e1ab51717806dc143f39a68e8": "industry.npz",
    "50dcfb0bdfd93a5022053fb2391a352d04fcdf8e726eb1a8ea26b9245661f830": "banks.jsonl",
    "063349cfb039bd39531e4a8ac1730b2e7250a7698cbe97f83a174f00ebec4ba3": "captions.json",
    "56bfbc93d269f3673304f0f5340101515c999835e588254bb845c6f9b8fec301": "expiry.json",
    "5c0e82da9fe81d3f0da6cfb49df3f217c017f713393083e10c4061405513cba8": "context.npz",
    "a98a7ec3d7b45eaeab52acfa2c520d35a89698b1d3e1ea5635830b34bd21fa55": "nym-pii-multilingual/model.safetensors",
    "d1b055c96c012d01242a9b0b255eb884164c7baf56b694ef9826fe5c37ab263c": "oeg-pii-ru-lite/model.safetensors",
    "0280f6f39f6012da50b6640bad438d9b7e763a1b0102094115d1b710c4dd79b6": "fastino/model.safetensors",
}

MODULES = {
    "pii": "__init__ contracts labels pipeline role_filters text_pipeline",
    "pii/ner": "__init__ config geography gliner nym rubert",
    "pii/pages": "__init__ layout line_metrics ocr raster requisites rotation tables",
    "pii/rules": ("__init__ cells columns core fields finance identity layout network "
                  "organizations scope wrapped"),
    "experiments": ("__init__ accepted_chain audit_r18 audit_updates bank_roles candidate captions card_context contact_fields dialogue "
                    "fastino_prefilter finance_pass foreign_pass geo_bounds guard_pass international_context login_context m1_runtime "
                    "number_pass passport_fields password_context pay_pass r18_context repeat "
                    "role_fields salary_rule_k tc_rules team_banks team_salary team_updates upgrade"),
    "experiments/accepted_rules": "__init__",
    "experiments/accepted_rules/g1": ("__init__ registry r_r3 r_r4 r_geolokaciya r_vin r_indeks "
                                      "r_pasport_kem_vydan r_dom_kvartira r_ulica"),
    "experiments/accepted_rules/g2": ("__init__ registry r_passport_number_series r_swift r_location r_bank "
                                      "r_inn_fl r_ogrn r_city r_industry r_surname r_organization"),
    "experiments/accepted_rules/g3": ("__init__ registry r_token r_birth_date r_inn_ul r_card_expiry r_snils "
                                      "r_vu_number r_vu_series r_pts r_password r_mac r_url r_osago"),
    "experiments/accepted_rules/g4": ("__init__ registry r_card_cvv r_card_pin r_login r_passport_div_code "
                                      "r_iban r_email"),
    "experiments/accepted_rules/g5": ("__init__ registry r_card_pan r_first_name r_ip r_patronymic "
                                      "r_phone r_esp r_settlement_account r_account r_password_fp"),
    "experiments/accepted_rules/g6": ("__init__ registry r_corr_account r_bik r_token_fp "
                                      "r_cookie_fn r_card_pin_fn r_vu_fn r_location_fn r_index_fn"),
    "experiments/accepted_rules/reserve": ("__init__ registry r_organization_fp r_card_expiry_fn r_card_cvv_fn "
                                           "r_password_fn r_birth_date_fn r_card_pan_fn"),
    "experiments/accepted_rules/tc3": "__init__ registry r_tc3_login_fn r_tc3_tech_fp r_tc3_password_fn",
    "experiments/accepted_rules/b34": ("__init__ registry r_clean_cookie r_clean_salary "
                                       "r_v1_industry v1_industry_cands"),
}
B34_INDUSTRY_MODEL_SHA = "1a09f4a8f7606f233bfc2cd1042ec2968027e51a06a422b9c3dfb43c4149c3d5"
# Контрольные суммы конфигураций и токенизаторов дополняют закрытую ведомость весов.
SIDECARS = {
    "nym-pii-multilingual": {
        "README.md": "a84e1c6c578ffad03c9c1a262d75be1e9d6375b23377043ab489fcc043a8b660",
        "config.json": "f283bae16ce8051136612ad081d7cf429530a1a1ac51f85f0a67659f97a6a5dc",
        "tokenizer.json": "e977adcc6faffc532cb774decca6a9e4f44ad6075930d625dee7cb1ac3aa6121",
        "tokenizer_config.json": "14b147f2a4f939d9b12ab36e9633917040dd948fa78ce283b03402e4cf2c9cba",
    },
    "fastino": {
        "README.md": "9a382396616ba83e13e3d2bf70a0bee7b17c5dbee2c97214911ec381af730cc7",
        "config.json": "164f17362bcf9d114067d3465e7374bfdd79ce6b605acb745de5a49dabb9595c",
        "encoder_config/config.json": "f27dd63cc43a248d2566f0b6ad7a115db353676ce0561dcbca45bac766464c1a",
        "tokenizer.json": "f6df10ec83bea993035b2dd7c39345a3d4fcf23421c2adb6cb4ffc1e6d1bc4b5",
        "tokenizer_config.json": "233beed1f1095cccfc7907cde31a8d90a0c6aa4fdfaf6493f8e55fd162e81ae6",
    },
    "oeg-pii-ru-lite": {
        "LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
        "NOTICE": "13ebdfafd412957186a4d2c9d7ef3d492df0ae23d22e71ce854029e077c9d162",
        "README.md": "3c048705997c55471db8ace716c619bc078ac746450f0f7e3279b90707dfa41c",
        "config.json": "6c2becddafefc9cbbb076c9fa98db1c1fa0b4da7693bab8686e22e6a50944218",
        "tokenizer.json": "a88b1299f12a43b0a0f3b8bf9e7eedd60291a418d09b57f5aee5db1731c8f575",
        "tokenizer_config.json": "93b675c824de38636007576fa6b9492ff1e4a04fb72b45487eb4e8e240dae65c",
    },
}


def check_path(path, root, directory=False):
    # resolve проверяет также вложенные ссылки в каталогах источника.
    if (not path.is_relative_to(root) or path.resolve(strict=True) != path
            or path.stat().st_dev != root.stat().st_dev
            or not (path.is_dir() if directory else path.is_file())):
        raise ValueError(f"Недопустимый путь: {path}")
    return path


def read(path, root, expected=None):
    raw = check_path(path, root).read_bytes()
    if expected and hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"Изменена ведомость: {path.name}")
    return raw.decode("utf-8")


def plan(profile, root, manifest):
    wheels = root / "packages/wheels"
    files = {}

    def add(target, source, digest=None):
        if (target in files or ".." in Path(target).parts or Path(target).is_absolute()
                or not re.fullmatch(r"[a-zA-Z0-9_./+-]+", target)):
            raise ValueError(f"Недопустимое имя: {target}")
        base = root if target.startswith(("models/", "wheels/")) else CODE
        files[target] = (check_path(source, base), digest, base)

    add("predict.py", CODE / "predict.py")
    modules = MODULES.copy()
    if profile != "upgrade":
        modules["experiments"] += " expiry_runtime features_card"
    if profile in ("candidate", "release"):
        modules["experiments"] += " industry"
    if profile in ("full", "focused"):
        modules["experiments"] += " oeg_fields"
    for folder, names in modules.items():
        for name in names.split():
            target = f"{folder}/{name}.py"
            add(target, CODE / target)
    add(
        "experiments/accepted_rules/b34/model.npz",
        CODE / "experiments/accepted_rules/b34/model.npz",
        B34_INDUSTRY_MODEL_SHA,
    )

    for model in json.loads(read(CODE / "tools/models-base.json", CODE, BASE_SHA)):
        for spec in model["files"]:
            target = f"models/{Path(model['repo']).name}/{spec['path']}"
            add(target, root / target, spec["sha256"])

    needed = {"context.npz", "captions.json", "banks.jsonl", "nym-pii-multilingual/model.safetensors"}
    if profile in ("candidate", "release"):
        needed.add("industry.npz")
    if profile != "upgrade":
        needed.update(("fastino/model.safetensors", "expiry.json"))
    if profile in ("full", "focused"):
        needed.add("oeg-pii-ru-lite/model.safetensors")
    for line in read(manifest, root).splitlines():
        digest, path = line.split(maxsplit=1)
        name = EXTRA.get(digest)
        if name is None or Path(path).name != Path(name).name:
            raise ValueError("Неизвестный файл или SHA-256 в ведомости дополнительных ресурсов")
        if name not in needed:
            continue
        needed.remove(name)
        source = root / path
        if "/" in name:
            folder = name.split("/")[0]
            for filename, sha in SIDECARS[folder].items():
                add(f"models/{folder}/{filename}", source.parent / filename, sha)
        add(f"models/{name}", source, digest)
    if needed:
        raise ValueError("В ведомости отсутствуют: " + ", ".join(sorted(needed)))

    requirements = CODE / "requirements.txt"
    pins = read(requirements, CODE)
    add("requirements.txt", requirements, hashlib.sha256(pins.encode()).hexdigest())
    wheel_names = {}
    for line in read(wheels / "SHA256SUMS", root).splitlines():
        sha, filename = line.split()
        if re.fullmatch(r"[a-zA-Z0-9_.+-]+\.whl", filename):
            wheel_names[sha] = filename
    for line in pins.splitlines():
        package, digest = line.split(" --hash=sha256:")
        if digest not in wheel_names:
            raise ValueError(f"Не найден пакет с требуемой суммой: {package}")
        wheel = wheel_names[digest]
        name, version, *_ = wheel.split("-")
        if f"{name.lower().replace('_', '-')}=={version}" != package:
            raise ValueError(f"Проверьте архив для {package}")
        add(f"wheels/{wheel}", wheels / wheel, digest)
    return files


def stage(profile, files, private):
    meta = private.stat()
    if meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("Для сборки нужен собственный закрытый каталог private")
    target = private / f"docker-{profile}"
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    dockerfile = read(CODE / "Dockerfile.dev", CODE)
    if dockerfile.count("PII_PROFILE=release") != 1:
        raise ValueError("Проверьте шаблон Dockerfile.dev")
    deny = read(CODE / "Dockerfile.dev.dockerignore", CODE)
    if [line for line in deny.splitlines() if line and not line.startswith("#")] != ["**"]:
        raise ValueError("В исходном каталоге все пути должны быть исключены")
    with tempfile.TemporaryDirectory(dir=private, prefix=".stage-") as temp:
        context = Path(temp) / "context"
        context.mkdir(mode=0o700)
        sums = []
        for name, (src, expected, base) in sorted(files.items()):
            dst = context / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            # Открываем только обычный файл. Повторная проверка источника перед чтением.
            fd = os.open(check_path(src, base), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f"Недопустимый источник: {name}")
                with dst.open("xb") as output:
                    shutil.copyfileobj(source, output, 1 << 20)
            with dst.open("rb") as staged:
                digest = hashlib.file_digest(staged, "sha256").hexdigest()
            if expected and digest != expected:
                raise ValueError(f"SHA-256 не совпал: {name}")
            if not name.startswith("wheels/"):
                sums.append(f"{digest}  {name}\n")
        (context / "SHA256SUMS").write_text("".join(sums), encoding="utf-8")
        (context / "Dockerfile").write_text(
            dockerfile.replace("PII_PROFILE=release", f"PII_PROFILE={profile}"), encoding="utf-8")
        (context / ".dockerignore").write_text(
            deny.rstrip() + "\n!SHA256SUMS\n" + "".join(f"!{n}\n" for n in sorted(files)),
            encoding="utf-8")
        context.rename(target)
    print(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="release")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="показать состав без чтения весов")
    mode.add_argument("--stage", action="store_true", help="проверить файлы и создать контекст")
    parser.add_argument("--root", type=Path, default=os.environ.get("GD_DATA_ROOT"))
    parser.add_argument("--manifest", type=Path, default=CODE.parent / "models.sha256")
    parser.add_argument("--private", type=Path, default=CODE.parent / "private")
    args = parser.parse_args()
    if not args.root:
        parser.error("Задайте --root или GD_DATA_ROOT с каталогом локальных ресурсов")
    root = args.root.absolute()
    os.umask(0o077)
    guard = root / "notes/tools/greendata-storage/run.py"
    read(guard, root, GUARD_SHA)
    subprocess.run(["python3", "-IB", str(guard), "--write-gib", "0"], check=True)
    # Сам guard проверяет каноническую точку. Дополнительно сверяем раздел параметра --root.
    uuid = subprocess.check_output(
        ["/usr/bin/findmnt", "-n", "-o", "UUID", "-T", str(root)], text=True).strip()
    if uuid != "cf3a12c2-9abb-4eed-ae82-25d53bc5b1b9":
        raise ValueError("Каталог ресурсов находится вне разрешённого раздела")
    files = plan(args.profile, root, args.manifest.absolute())
    size = sum(src.stat().st_size for src, _, _ in files.values())
    gib = (size >> 30) + 1
    print(f"{args.profile}: {len(files)} входов, резерв на запись {gib} ГиБ")
    if not args.stage:
        print(*sorted(files), sep="\n")
        return
    private = check_path(args.private.absolute(), root, directory=True)
    if private.is_relative_to(CODE):
        raise ValueError("Каталог контекста должен находиться вне рабочего дерева")
    subprocess.run(["python3", "-IB", str(guard), "--write-gib", str(gib)], check=True)
    stage(args.profile, files, private)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Подготовка остановлена. {error}") from error
