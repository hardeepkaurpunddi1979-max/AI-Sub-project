"""
Text utility functions.

Provides helper functions for text preprocessing and analysis.
"""

import re
import string
from typing import List, Optional


def clean_text(text: str) -> str:
    """
    Clean and normalize text for analysis.

    Args:
        text: Raw input text

    Returns:
        Cleaned text
    """
    if not text:
        return ""

    # Remove extra whitespace
    text = " ".join(text.split())

    # Remove control characters
    text = "".join(char for char in text if ord(char) >= 32 or char in "\n\r\t")

    return text.strip()


def extract_keywords(text: str, max_keywords: int = 10) -> List[str]:
    """
    Extract important keywords from text.

    Args:
        text: Input text
        max_keywords: Maximum number of keywords to return

    Returns:
        List of extracted keywords
    """
    if not text:
        return []

    # Common stop words to exclude
    stop_words = {
        "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for",
        "of", "with", "by", "from", "is", "are", "was", "were", "be", "been",
        "being", "have", "has", "had", "do", "does", "did", "will", "would",
        "could", "should", "may", "might", "must", "shall", "can", "need",
        "it", "its", "this", "that", "these", "those", "i", "you", "he",
        "she", "we", "they", "what", "which", "who", "whom", "whose",
    }

    # Extract words
    words = re.findall(r"\b[a-zA-Z]{3,}\b", text.lower())

    # Filter stop words and count frequency
    word_freq = {}
    for word in words:
        if word not in stop_words:
            word_freq[word] = word_freq.get(word, 0) + 1

    # Sort by frequency
    sorted_words = sorted(word_freq.items(), key=lambda x: x[1], reverse=True)

    return [word for word, _ in sorted_words[:max_keywords]]


def count_sentences(text: str) -> int:
    """Count the number of sentences in text."""
    if not text:
        return 0

    # Simple sentence boundary detection
    sentences = re.split(r"[.!?]+", text)
    return len([s for s in sentences if s.strip()])


def calculate_readability_score(text: str) -> float:
    """
    Calculate a simple readability score.

    Higher scores indicate more complex text.

    Args:
        text: Input text

    Returns:
        Readability score
    """
    if not text:
        return 0.0

    words = text.split()
    sentences = count_sentences(text)

    if not words or not sentences:
        return 0.0

    # Average words per sentence
    avg_words_per_sentence = len(words) / sentences

    # Average syllables per word (simplified)
    total_syllables = sum(count_syllables(word) for word in words)
    avg_syllables_per_word = total_syllables / len(words)

    # Simple Flesch-like score
    score = 206.835 - (1.015 * avg_words_per_sentence) - (84.6 * avg_syllables_per_word)

    return max(0.0, min(100.0, score))


def count_syllables(word: str) -> int:
    """
    Estimate syllable count for a word.

    This is a simplified approximation.

    Args:
        word: Input word

    Returns:
        Estimated syllable count
    """
    if not word:
        return 0

    word = word.lower()

    # Count vowel groups
    vowels = "aeiouy"
    count = 0
    prev_is_vowel = False

    for char in word:
        is_vowel = char in vowels
        if is_vowel and not prev_is_vowel:
            count += 1
        prev_is_vowel = is_vowel

    # Adjust for silent e
    if word.endswith("e") and count > 1:
        count -= 1

    return max(1, count)


def has_excessive_punctuation(text: str, threshold: int = 3) -> bool:
    """
    Check if text has excessive punctuation.

    Args:
        text: Input text
        threshold: Maximum allowed consecutive punctuation

    Returns:
        True if excessive punctuation detected
    """
    if not text:
        return False

    # Check for repeated punctuation
    pattern = r"([!?.])\1{" + str(threshold - 1) + r",}"
    return bool(re.search(pattern, text))


def contains_all_caps_words(text: str, min_length: int = 4) -> bool:
    """
    Check if text contains all-caps words.

    Args:
        text: Input text
        min_length: Minimum word length to consider

    Returns:
        True if all-caps words found
    """
    if not text:
        return False

    words = text.split()
    for word in words:
        clean_word = word.strip(string.punctuation)
        if len(clean_word) >= min_length and clean_word.isupper() and clean_word.isalpha():
            return True

    return False
