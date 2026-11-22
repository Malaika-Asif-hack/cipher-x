"""Small, explainable ciphertext-only experiments for a classical cipher lab.

The attacker functions never receive the ground-truth plaintext or secret key.
Only the evaluator compares their output with the answer after an attempt.
"""

from collections import Counter
from time import perf_counter

from .engine import Keys, transform, vigenere
from .analysis import ENGLISH, letters, chi_score, candidates

CORPUS = (
    "The students arrived at the university library early in the morning. They borrowed several books about history and science, found a quiet table near the window, and began preparing for their next examination. ",
    "A small research team designed an experiment to understand how information changes when letters are substituted and rearranged. Every observation was recorded carefully so another person could repeat the investigation and check its conclusions. ",
    "The fictional campus shop sells notebooks, comfortable clothing, and useful accessories. A customer selects products and reviews the basket before submitting an order. The administrator later retrieves the stored record and checks the recovered details. ",
    "During the afternoon meeting, the teacher asked each group to explain its method in ordinary language. Clear evidence was more important than complicated terminology. The strongest presentations connected a working application with a thoughtful discussion of its limitations. ",
    "Before writing the report, the researchers compared their results with the original messages. Some candidates contained familiar words, while others looked convincing only because common letters appeared frequently. A statistical clue was not treated as proof of correct recovery. ",
    "The delivery assistant organized the packages by destination and checked the quantities against a printed list. One parcel contained a notebook and another contained a cotton shirt. All names and addresses in this demonstration were fictional examples created for the classroom. ",
    "On a rainy evening, a group of friends discussed their plans over tea. They wanted to build something useful, learn new programming skills, and make their project easy for other students to understand. They divided the work into small tasks and tested each part before continuing. ",
    "Software becomes easier to maintain when its functions have clear responsibilities. Input validation should explain what went wrong, and tests should include unusual cases as well as ordinary ones. A successful demonstration should be understandable without a long technical introduction. ",
    "An encrypted message can still reveal patterns. Common letters, repeated sequences, and the length of the message may provide clues to an observer. The value of an experiment lies in measuring these effects honestly rather than assuming that an additional transformation guarantees security. ",
    "The class compared short messages with longer passages of ordinary English. Longer samples often supplied more useful evidence about letter frequencies, although unusual vocabulary could still lead to mistakes. The students recorded both successful and unsuccessful attempts in their final results. ",
    "Each performance measurement used the same input and configuration. The program first completed a warm up run and then repeated the operation several times. The team kept algorithm processing separate from reading files, sending requests, and drawing charts on the screen. ",
    "After completing the project, the students practiced answering questions about the design. They could explain how the original message was recovered, why a guess might be ambiguous, and which features would need to change before a real service could handle confidential information. ",
)


def recover_vigenere(ciphertext: str, key_length: int) -> dict:
    """Recover one candidate key using independent chi-square shift ranking.

    Known key length is an explicit teaching assumption. Each stream tests all
    26 shifts. Low scores are clues, never calibrated confidence percentages.
    """
    if type(key_length) is not int or not 1 <= key_length <= 12:
        raise ValueError("Key length must be an integer between 1 and 12.")
    stream = letters(ciphertext)
    if len(stream) < key_length:
        raise ValueError("The ciphertext needs at least one letter per key position.")
    steps = []
    key = ""
    for position in range(key_length):
        group = stream[position::key_length]
        ranked = []
        for shift in range(26):
            letter = chr(65 + shift)
            trial = vigenere(group, letter, True)
            ranked.append(
                {"key_letter": letter, "score": chi_score(trial), "preview": trial[:36]}
            )
        ranked.sort(key=lambda row: (row["score"], row["key_letter"]))
        key += ranked[0]["key_letter"]
        steps.append(
            {
                "position": position + 1,
                "group_preview": group[:48],
                "letters": len(group),
                "selected": ranked[0]["key_letter"],
                "candidates": ranked[:4],
            }
        )
    return {
        "key": key,
        "recovered": vigenere(ciphertext, key, True),
        "steps": steps,
        "attempts": key_length * 26,
    }


def learning_demo(sample: str = "campus", length: int = 1400) -> dict:
    """Create a synthetic challenge, call the blinded attacker, then evaluate."""
    settings = {
        "campus": (0, "LEMON"),
        "research": (3, "ORBIT"),
        "delivery": (5, "MINT"),
    }
    if sample not in settings:
        raise ValueError("Choose campus, research, or delivery.")
    if type(length) is not int or length not in (120, 450, 1400):
        raise ValueError("Choose a sample length of 120, 450, or 1400 characters.")
    offset, secret = settings[sample]
    text = "".join(CORPUS[offset:] + CORPUS[:offset])[:length]
    ciphertext = vigenere(text, secret)
    start = perf_counter()
    result = recover_vigenere(ciphertext, len(secret))
    elapsed = (perf_counter() - start) * 1000
    recovered = result["recovered"]
    matches = sum(a == b for a, b in zip(text, recovered))
    alpha_positions = [
        (a, b) for a, b in zip(text, recovered) if a.isascii() and a.isalpha()
    ]
    result.update(
        {
            "original": text,
            "ciphertext": ciphertext,
            "actual_key": secret,
            "key_length": len(secret),
            "attack_ms": elapsed,
            "accuracy": 100 * matches / len(text),
            "matches": matches,
            "characters": len(text),
            "letter_accuracy": 100
            * sum(a == b for a, b in alpha_positions)
            / len(alpha_positions),
            "exact": recovered == text,
            "original_frequencies": Counter(letters(text)),
            "assumptions": "English ASCII-letter Vigenere; exact key length supplied. No original text or secret key is passed to the attacker. The evaluator reveals the answer only after the attempt. Spaces and punctuation remain unchanged and count in character accuracy.",
        }
    )
    return result


def ranked_guess(ciphertext: str, mode: str, budget: int) -> dict:
    """Bounded tiny-domain attack with explicit abstention on tied plaintexts."""
    trials = []
    for key in candidates(mode)[:budget]:
        trial = transform(ciphertext, mode, key, True)
        trials.append((chi_score(trial), trial))
    trials.sort(key=lambda row: row[0])
    score, preview = trials[0]
    tied = {text for value, text in trials if abs(value - score) < 1e-8}
    ambiguous = len(tied) > 1
    return {
        "recovered": "" if ambiguous else preview,
        "ambiguous": ambiguous,
        "tied_plaintexts": len(tied),
        "attempts": len(trials),
    }


def balanced_comparison(budget: int = 12) -> dict:
    """Every domain key is tested equally against 12 distinct fixed passages.

    No random key draws. Abstentions count as zero recovery, never as a lucky
    first-candidate success. This is domain-specific, not a security ranking.
    """
    if type(budget) is not int or not 1 <= budget <= 36:
        raise ValueError("Budget must be between 1 and 36.")
    rows = []
    for mode in ("vigenere", "columnar", "hybrid", "double"):
        domain = candidates(mode)
        success = unresolved = 0
        accuracies, times = [], []
        for original in CORPUS:
            for secret in domain:
                ciphertext = transform(original, mode, secret)
                start = perf_counter()
                result = ranked_guess(ciphertext, mode, budget)
                times.append((perf_counter() - start) * 1000)
                recovered = result["recovered"]
                unresolved += result["ambiguous"]
                success += recovered == original
                accuracies.append(
                    100
                    * sum(a == b for a, b in zip(original, recovered))
                    / len(original)
                )
        count = len(times)
        covered = min(budget, len(domain))
        rows.append(
            {
                "mode": mode,
                "success_rate": 100 * success / count,
                "accuracy": sum(accuracies) / count,
                "attack_ms": sum(times) / count,
                "ambiguous_rate": 100 * unresolved / count,
                "search_space": len(domain),
                "attempts": covered,
                "coverage": 100 * covered / len(domain),
                "cases": count,
                "successes": success,
                "baseline": 100 / len(domain),
            }
        )
    return {
        "rows": rows,
        "budget": budget,
        "cases": "12 passages × every domain key",
        "seed": "none (balanced enumeration)",
        "method": "English letter chi-square ranks a published tiny domain: Vigenere {A,B,C}, columnar {AB,BA}; double uses both domains twice. All domain keys are evaluated equally across 12 distinct English passages. Equal-score candidates with different plaintexts cause abstention (zero success and zero character recovery). Coverage counts key configurations, not distinct transformations. The baseline is a uniformly random guess of the exact key configuration; equivalent configurations can produce the same plaintext. No security-strength percentage is inferred.",
    }


def learning_summary() -> dict:
    """Return key-free reference-attack evidence for exports."""
    result = learning_demo("campus", 1400)
    fields = (
        "accuracy",
        "letter_accuracy",
        "attack_ms",
        "exact",
        "attempts",
        "characters",
        "key_length",
        "assumptions",
    )
    return {"sample": "campus", **{field: result[field] for field in fields}}
