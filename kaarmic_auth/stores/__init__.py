# Copyright 2026 Krishna (Kaarmic Labs) - https://kaarmiclabs.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Stores package for kaarmic_auth
"""

from .memory import MemoryAccessTokenStore, MemoryUserSessionIndexStore
from .mongo import MongoRefreshTokenStore, MongoUserSessionIndexStore

__all__ = [
    "MemoryAccessTokenStore",
    "MemoryUserSessionIndexStore",
    "MongoRefreshTokenStore",
    "MongoUserSessionIndexStore",
]
