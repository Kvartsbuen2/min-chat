// Tiny standalone WebAssembly Chess Engine (C -> wasm32, zero stdlib)
// Shared identically by both Node.js server (authoritative validation) and browser client (instant UI + replay).
// Square indexing: sq = row * 8 + col, where row 0 = rank 8 (Black back rank), row 7 = rank 1 (White back rank), col 0 = a, col 7 = h.
// Piece encoding: 0 = empty; 1..6 = White (P,N,B,R,Q,K); 9..14 = Black (p,n,b,r,q,k). Bit 3 (8) = Black.

typedef unsigned char u8;
typedef int i32;

static u8 board[64];
static u8 legal_buf[64];
static i32 turn = 0;      // 0 = White, 1 = Black
static i32 castling = 15; // 1=WK, 2=WQ, 4=BK, 8=BQ
static i32 ep_sq = -1;    // en passant target square, or -1
static i32 halfmove = 0;
static i32 fullmove = 1;

static inline i32 p_type(u8 p) { return p & 7; }
static inline i32 p_color(u8 p) { return p ? ((p >> 3) & 1) : -1; }
static inline u8 make_piece(i32 color, i32 type) { return (u8)((color << 3) | type); }

static const i32 KNIGHT_DR[8] = {-2,-2,-1,-1, 1, 1, 2, 2};
static const i32 KNIGHT_DC[8] = {-1, 1,-2, 2,-2, 2,-1, 1};
static const i32 KING_DR[8]   = {-1,-1,-1, 0, 0, 1, 1, 1};
static const i32 KING_DC[8]   = {-1, 0, 1,-1, 1,-1, 0, 1};
static const i32 BISH_DR[4]   = {-1,-1, 1, 1};
static const i32 BISH_DC[4]   = {-1, 1,-1, 1};
static const i32 ROOK_DR[4]   = {-1, 1, 0, 0};
static const i32 ROOK_DC[4]   = { 0, 0,-1, 1};

__attribute__((export_name("get_board_ptr")))
u8* get_board_ptr(void) { return board; }

__attribute__((export_name("get_legal_buf_ptr")))
u8* get_legal_buf_ptr(void) { return legal_buf; }

__attribute__((export_name("get_turn")))
i32 get_turn(void) { return turn; }

__attribute__((export_name("get_castling")))
i32 get_castling(void) { return castling; }

__attribute__((export_name("get_ep_sq")))
i32 get_ep_sq(void) { return ep_sq; }

__attribute__((export_name("get_halfmove")))
i32 get_halfmove(void) { return halfmove; }

__attribute__((export_name("get_fullmove")))
i32 get_fullmove(void) { return fullmove; }

__attribute__((export_name("init_board")))
void init_board(void) {
  static const u8 back[8] = {4, 2, 3, 5, 6, 3, 2, 4};
  for (i32 i = 0; i < 64; i++) board[i] = 0;
  for (i32 c = 0; c < 8; c++) {
    board[0 * 8 + c] = make_piece(1, back[c]);
    board[1 * 8 + c] = make_piece(1, 1);
    board[6 * 8 + c] = make_piece(0, 1);
    board[7 * 8 + c] = make_piece(0, back[c]);
  }
  turn = 0;
  castling = 15;
  ep_sq = -1;
  halfmove = 0;
  fullmove = 1;
}

__attribute__((export_name("get_king_sq")))
i32 get_king_sq(i32 color) {
  u8 k = make_piece(color & 1, 6);
  for (i32 i = 0; i < 64; i++) {
    if (board[i] == k) return i;
  }
  return -1;
}

// Returns 1 if square `sq` is attacked by `by_color` (0=White, 1=Black)
static i32 is_sq_attacked(i32 sq, i32 by_color) {
  if (sq < 0 || sq >= 64) return 0;
  i32 r = sq >> 3, c = sq & 7;

  // Pawn attacks
  i32 pr = by_color == 0 ? (r + 1) : (r - 1);
  if (pr >= 0 && pr < 8) {
    u8 pawn = make_piece(by_color, 1);
    if (c > 0 && board[(pr << 3) | (c - 1)] == pawn) return 1;
    if (c < 7 && board[(pr << 3) | (c + 1)] == pawn) return 1;
  }

  // Knight attacks
  u8 knight = make_piece(by_color, 2);
  for (i32 i = 0; i < 8; i++) {
    i32 nr = r + KNIGHT_DR[i], nc = c + KNIGHT_DC[i];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      if (board[(nr << 3) | nc] == knight) return 1;
    }
  }

  // King attacks
  u8 king = make_piece(by_color, 6);
  for (i32 i = 0; i < 8; i++) {
    i32 nr = r + KING_DR[i], nc = c + KING_DC[i];
    if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      if (board[(nr << 3) | nc] == king) return 1;
    }
  }

  // Bishop / Queen diagonal rays
  u8 bish = make_piece(by_color, 3);
  u8 queen = make_piece(by_color, 5);
  for (i32 d = 0; d < 4; d++) {
    i32 nr = r + BISH_DR[d], nc = c + BISH_DC[d];
    while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      u8 p = board[(nr << 3) | nc];
      if (p) {
        if (p == bish || p == queen) return 1;
        break;
      }
      nr += BISH_DR[d];
      nc += BISH_DC[d];
    }
  }

  // Rook / Queen orthogonal rays
  u8 rook = make_piece(by_color, 4);
  for (i32 d = 0; d < 4; d++) {
    i32 nr = r + ROOK_DR[d], nc = c + ROOK_DC[d];
    while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
      u8 p = board[(nr << 3) | nc];
      if (p) {
        if (p == rook || p == queen) return 1;
        break;
      }
      nr += ROOK_DR[d];
      nc += ROOK_DC[d];
    }
  }
  return 0;
}

__attribute__((export_name("is_in_check")))
i32 is_in_check(i32 color) {
  i32 ks = get_king_sq(color & 1);
  if (ks < 0) return 0;
  return is_sq_attacked(ks, (color & 1) ^ 1);
}

// Check if moving from -> to (assuming pseudo-legal) leaves `color` king safe
static i32 leaves_king_safe(i32 from, i32 to, i32 color, i32 is_ep) {
  u8 saved_from = board[from];
  u8 saved_to = board[to];
  i32 ep_cap_sq = -1;
  u8 saved_ep = 0;

  board[to] = saved_from;
  board[from] = 0;
  if (is_ep) {
    ep_cap_sq = (color == 0) ? (to + 8) : (to - 8);
    saved_ep = board[ep_cap_sq];
    board[ep_cap_sq] = 0;
  }

  i32 safe = !is_in_check(color);

  board[from] = saved_from;
  board[to] = saved_to;
  if (is_ep && ep_cap_sq >= 0) board[ep_cap_sq] = saved_ep;
  return safe;
}

// Generates all strictly legal destinations for piece on `from_sq` (must belong to `turn`)
__attribute__((export_name("get_legal_dests")))
i32 get_legal_dests(i32 from_sq) {
  if (from_sq < 0 || from_sq >= 64) return 0;
  u8 p = board[from_sq];
  if (!p || p_color(p) != turn) return 0;

  i32 cnt = 0;
  i32 color = turn;
  i32 opp = color ^ 1;
  i32 pt = p_type(p);
  i32 r = from_sq >> 3, c = from_sq & 7;

  if (pt == 1) {
    // Pawn
    i32 dir = color == 0 ? -1 : 1;
    i32 start_r = color == 0 ? 6 : 1;
    i32 r1 = r + dir;
    if (r1 >= 0 && r1 < 8) {
      i32 s1 = (r1 << 3) | c;
      if (board[s1] == 0) {
        if (leaves_king_safe(from_sq, s1, color, 0)) legal_buf[cnt++] = (u8)s1;
        if (r == start_r) {
          i32 s2 = ((r + dir * 2) << 3) | c;
          if (board[s2] == 0 && leaves_king_safe(from_sq, s2, color, 0)) {
            legal_buf[cnt++] = (u8)s2;
          }
        }
      }
      // Captures + En Passant
      for (i32 dc = -1; dc <= 1; dc += 2) {
        i32 nc = c + dc;
        if (nc < 0 || nc >= 8) continue;
        i32 cap_sq = (r1 << 3) | nc;
        if (board[cap_sq] && p_color(board[cap_sq]) == opp) {
          if (leaves_king_safe(from_sq, cap_sq, color, 0)) legal_buf[cnt++] = (u8)cap_sq;
        } else if (cap_sq == ep_sq) {
          if (leaves_king_safe(from_sq, cap_sq, color, 1)) legal_buf[cnt++] = (u8)cap_sq;
        }
      }
    }
  } else if (pt == 2) {
    // Knight
    for (i32 i = 0; i < 8; i++) {
      i32 nr = r + KNIGHT_DR[i], nc = c + KNIGHT_DC[i];
      if (nr < 0 || nr >= 8 || nc < 0 || nc >= 8) continue;
      i32 to = (nr << 3) | nc;
      if (board[to] == 0 || p_color(board[to]) == opp) {
        if (leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
      }
    }
  } else if (pt == 3 || pt == 4 || pt == 5) {
    // Sliding pieces: Bishop, Rook, Queen
    if (pt == 3 || pt == 5) {
      for (i32 d = 0; d < 4; d++) {
        i32 nr = r + BISH_DR[d], nc = c + BISH_DC[d];
        while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
          i32 to = (nr << 3) | nc;
          if (board[to] == 0) {
            if (leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
          } else {
            if (p_color(board[to]) == opp && leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
            break;
          }
          nr += BISH_DR[d];
          nc += BISH_DC[d];
        }
      }
    }
    if (pt == 4 || pt == 5) {
      for (i32 d = 0; d < 4; d++) {
        i32 nr = r + ROOK_DR[d], nc = c + ROOK_DC[d];
        while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
          i32 to = (nr << 3) | nc;
          if (board[to] == 0) {
            if (leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
          } else {
            if (p_color(board[to]) == opp && leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
            break;
          }
          nr += ROOK_DR[d];
          nc += ROOK_DC[d];
        }
      }
    }
  } else if (pt == 6) {
    // King normal moves
    for (i32 i = 0; i < 8; i++) {
      i32 nr = r + KING_DR[i], nc = c + KING_DC[i];
      if (nr < 0 || nr >= 8 || nc < 0 || nc >= 8) continue;
      i32 to = (nr << 3) | nc;
      if (board[to] == 0 || p_color(board[to]) == opp) {
        if (leaves_king_safe(from_sq, to, color, 0)) legal_buf[cnt++] = (u8)to;
      }
    }
    // Castling
    if (!is_sq_attacked(from_sq, opp)) {
      if (color == 0 && from_sq == 60) {
        if ((castling & 1) && board[61] == 0 && board[62] == 0 && board[63] == make_piece(0, 4)
            && !is_sq_attacked(61, 1) && !is_sq_attacked(62, 1)) {
          legal_buf[cnt++] = 62;
        }
        if ((castling & 2) && board[59] == 0 && board[58] == 0 && board[57] == 0 && board[56] == make_piece(0, 4)
            && !is_sq_attacked(59, 1) && !is_sq_attacked(58, 1)) {
          legal_buf[cnt++] = 58;
        }
      } else if (color == 1 && from_sq == 4) {
        if ((castling & 4) && board[5] == 0 && board[6] == 0 && board[7] == make_piece(1, 4)
            && !is_sq_attacked(5, 0) && !is_sq_attacked(6, 0)) {
          legal_buf[cnt++] = 6;
        }
        if ((castling & 8) && board[3] == 0 && board[2] == 0 && board[1] == 0 && board[0] == make_piece(1, 4)
            && !is_sq_attacked(3, 0) && !is_sq_attacked(2, 0)) {
          legal_buf[cnt++] = 2;
        }
      }
    }
  }
  return cnt;
}

// Executes move if strictly legal. Returns 0 if illegal, else bitmask (>0):
// 1=ok, 2=capture, 4=castleK, 8=castleQ, 16=ep, 32=promo, 64=givesCheck
__attribute__((export_name("make_move")))
i32 make_move(i32 from_sq, i32 to_sq, i32 promo_type) {
  i32 cnt = get_legal_dests(from_sq);
  i32 found = 0;
  for (i32 i = 0; i < cnt; i++) {
    if (legal_buf[i] == (u8)to_sq) { found = 1; break; }
  }
  if (!found) return 0;

  u8 p = board[from_sq];
  i32 color = turn;
  i32 pt = p_type(p);
  i32 flags = 1;
  i32 is_cap = board[to_sq] != 0;

  // En passant capture
  if (pt == 1 && to_sq == ep_sq) {
    i32 cap_sq = (color == 0) ? (to_sq + 8) : (to_sq - 8);
    board[cap_sq] = 0;
    is_cap = 1;
    flags |= 16;
  }
  if (is_cap) flags |= 2;

  // Move piece
  board[to_sq] = p;
  board[from_sq] = 0;

  // Castling rook shift
  if (pt == 6) {
    if (from_sq == 60 && to_sq == 62) { board[61] = board[63]; board[63] = 0; flags |= 4; }
    else if (from_sq == 60 && to_sq == 58) { board[59] = board[56]; board[56] = 0; flags |= 8; }
    else if (from_sq == 4 && to_sq == 6) { board[5] = board[7]; board[7] = 0; flags |= 4; }
    else if (from_sq == 4 && to_sq == 2) { board[3] = board[0]; board[0] = 0; flags |= 8; }
  }

  // Pawn promotion
  i32 to_r = to_sq >> 3;
  if (pt == 1 && (to_r == 0 || to_r == 7)) {
    i32 pr = (promo_type >= 2 && promo_type <= 5) ? promo_type : 5;
    board[to_sq] = make_piece(color, pr);
    flags |= 32;
  }

  // Update en passant square
  if (pt == 1 && ((from_sq - to_sq) == 16 || (to_sq - from_sq) == 16)) {
    ep_sq = (from_sq + to_sq) >> 1;
  } else {
    ep_sq = -1;
  }

  // Update castling rights (moving king/rook or capturing rook on corner square)
  if (from_sq == 60 || to_sq == 60) castling &= ~(1 | 2);
  if (from_sq == 63 || to_sq == 63) castling &= ~1;
  if (from_sq == 56 || to_sq == 56) castling &= ~2;
  if (from_sq == 4  || to_sq == 4)  castling &= ~(4 | 8);
  if (from_sq == 7  || to_sq == 7)  castling &= ~4;
  if (from_sq == 0  || to_sq == 0)  castling &= ~8;

  // Halfmove & fullmove clocks
  if (pt == 1 || is_cap) halfmove = 0;
  else halfmove++;
  if (color == 1) fullmove++;

  turn ^= 1;
  if (is_in_check(turn)) flags |= 64;
  return flags;
}

static i32 has_any_legal_move(void) {
  for (i32 sq = 0; sq < 64; sq++) {
    u8 p = board[sq];
    if (p && p_color(p) == turn) {
      if (get_legal_dests(sq) > 0) return 1;
    }
  }
  return 0;
}

static i32 is_insufficient_material(void) {
  i32 minors = 0;
  i32 bish_sq_color = -1;
  i32 bish_count = 0;
  for (i32 sq = 0; sq < 64; sq++) {
    u8 p = board[sq];
    if (!p) continue;
    i32 pt = p_type(p);
    if (pt == 1 || pt == 4 || pt == 5) return 0; // pawn, rook, queen can mate
    if (pt == 2 || pt == 3) {
      minors++;
      if (minors > 2) return 0;
      if (pt == 3) {
        i32 sc = ((sq >> 3) + (sq & 7)) & 1;
        if (bish_sq_color >= 0 && bish_sq_color != sc) return 0;
        bish_sq_color = sc;
        bish_count++;
      }
    }
  }
  if (minors <= 1) return 1; // K vs K, K+B vs K, K+N vs K
  if (minors == 2 && bish_count == 2) return 1; // K+B vs K+B on same square color
  return 0;
}

// 0=ongoing, 1=check, 2=checkmate, 3=stalemate, 4=insufficient_material, 5=50_move_draw
__attribute__((export_name("get_status")))
i32 get_status(void) {
  i32 in_chk = is_in_check(turn);
  if (!has_any_legal_move()) {
    return in_chk ? 2 : 3;
  }
  if (is_insufficient_material()) return 4;
  if (halfmove >= 100) return 5;
  return in_chk ? 1 : 0;
}
