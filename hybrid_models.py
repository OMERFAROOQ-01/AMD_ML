"""Research-oriented MLP feature extractor + classical classifier hybrids.

These are practical project implementations inspired by MLP-SVM and MLP-DT
research directions. They are not claimed to be exact reproductions of any paper.
"""
from __future__ import annotations

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier


class _MLPFeatureHybrid(ClassifierMixin, BaseEstimator):
    """Train an MLP, use its hidden-layer activations as learned features."""

    def __init__(self, hidden_layer_sizes=(128, 64), max_iter=150,
                 random_state=42, early_stopping=True):
        self.hidden_layer_sizes = hidden_layer_sizes
        self.max_iter = max_iter
        self.random_state = random_state
        self.early_stopping = early_stopping

    def _hidden_features(self, X):
        values = self.scaler_.transform(np.asarray(X, dtype=float))
        # MLPClassifier's default hidden activation is ReLU.
        for weights, bias in zip(self.mlp_.coefs_[:-1], self.mlp_.intercepts_[:-1]):
            values = np.maximum(0.0, values @ weights + bias)
        return values

    def fit(self, X, y):
        self.scaler_ = StandardScaler()
        scaled = self.scaler_.fit_transform(np.asarray(X, dtype=float))
        self.mlp_ = MLPClassifier(
            hidden_layer_sizes=self.hidden_layer_sizes,
            activation="relu",
            solver="adam",
            max_iter=self.max_iter,
            random_state=self.random_state,
            early_stopping=self.early_stopping,
            n_iter_no_change=12,
        )
        self.mlp_.fit(scaled, y)
        learned_features = self._hidden_features(X)
        self.classifier_ = self._make_classifier()
        self.classifier_.fit(learned_features, y)
        self.classes_ = self.classifier_.classes_
        return self

    def predict(self, X):
        return self.classifier_.predict(self._hidden_features(X))

    def predict_proba(self, X):
        return self.classifier_.predict_proba(self._hidden_features(X))


class HybridMLPSVMClassifier(_MLPFeatureHybrid):
    """MLP hidden representation followed by an RBF SVM classifier."""

    def _make_classifier(self):
        return SVC(kernel="rbf", C=1.0, gamma="scale", probability=True,
                   random_state=self.random_state, cache_size=1000)


class HybridMLPDecisionTreeClassifier(_MLPFeatureHybrid):
    """MLP hidden representation followed by a decision-tree classifier."""

    def __init__(self, hidden_layer_sizes=(128, 64), max_iter=150,
                 random_state=42, early_stopping=True, max_depth=None,
                 min_samples_leaf=2):
        super().__init__(hidden_layer_sizes, max_iter, random_state, early_stopping)
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf

    def _make_classifier(self):
        return DecisionTreeClassifier(
            max_depth=self.max_depth,
            min_samples_leaf=self.min_samples_leaf,
            random_state=self.random_state,
        )
