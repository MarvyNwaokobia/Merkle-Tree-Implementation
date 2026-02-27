use sha2::{Digest, Sha256};
pub type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
}

impl std::fmt::Display for Direction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Direction::Left  => write!(f, "left"),
            Direction::Right => write!(f, "right"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProofStep {
    pub direction: Direction,
    pub hash: Hash,
}

pub fn hash_leaf(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

pub fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub struct MerkleTree {
    pub depth: usize,
    pub capacity: usize,
    next_index: usize,
    tree: Vec<Hash>,
    empty: Vec<Hash>,
}

impl MerkleTree {
   
    pub fn new(depth: usize) -> Self {
        assert!(depth >= 1, "depth must be >= 1");

        let capacity = 1 << depth;              
        let tree_size = 1 << (depth + 1);       

        let sentinel: Hash = Sha256::digest([0xff; 32]).into();

        let mut empty: Vec<Hash> = Vec::with_capacity(depth + 1);
        empty.push(sentinel);
        for _ in 0..depth {
            let top = *empty.last().unwrap();
            empty.push(hash_pair(&top, &top));
        }

        let mut this = MerkleTree {
            depth,
            capacity,
            next_index: 0,
            tree: vec![[0u8; 32]; tree_size],
            empty,
        };

        this.init_empty();
        this
    }

    fn init_empty(&mut self) {
        let leaf_start = 1 << self.depth;
        for i in 0..self.capacity {
            self.tree[leaf_start + i] = self.empty[0];
        }
        for i in (1..leaf_start).rev() {
            self.tree[i] = hash_pair(&self.tree[2 * i], &self.tree[2 * i + 1]);
        }
    }

    pub fn add(&mut self, data: &[u8]) -> Result<usize, String> {
        if self.next_index >= self.capacity {
            return Err(format!(
                "Tree is full ({} leaves). Create a new tree with a larger depth.",
                self.capacity
            ));
        }
        let idx = self.next_index;
        self.set_leaf(idx, data);
        self.next_index += 1;
        Ok(idx)
    }

    pub fn update(&mut self, leaf_index: usize, data: &[u8]) -> Result<(), String> {
        if leaf_index >= self.next_index {
            return Err(format!(
                "leaf_index {} is out of range [0, {}]. Only populated leaves can be updated.",
                leaf_index,
                self.next_index.saturating_sub(1)
            ));
        }
        self.set_leaf(leaf_index, data);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn root(&self) -> String {
        hex::encode(self.tree[1])
    }

    pub fn root_bytes(&self) -> Hash {
        self.tree[1]
    }

    pub fn get_proof(&self, leaf_index: usize) -> Result<Vec<ProofStep>, String> {
        if leaf_index >= self.next_index {
            return Err(format!(
                "leaf_index {} out of range [0, {}].",
                leaf_index,
                self.next_index.saturating_sub(1)
            ));
        }

        let mut proof = Vec::with_capacity(self.depth);
        let mut node = (1 << self.depth) + leaf_index;  

        while node > 1 {
            let (sibling, direction) = if node % 2 == 0 {
                (node + 1, Direction::Right)  
            } else {
                (node - 1, Direction::Left) 
            };
            proof.push(ProofStep {
                direction,
                hash: self.tree[sibling],
            });
            node /= 2;
        }

        Ok(proof)
    }

    pub fn verify_proof(
        leaf_data: &[u8],
        _leaf_index: usize,
        proof: &[ProofStep],
        root: &Hash,
    ) -> bool {
        let mut current = hash_leaf(leaf_data);

        for step in proof {
            current = match step.direction {
                Direction::Right => hash_pair(&current, &step.hash),
                Direction::Left  => hash_pair(&step.hash, &current),
            };
        }

        &current == root
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.next_index
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.next_index == 0
    }

    pub fn display(&self, short: bool) {
        println!(
            "\nMerkle Tree  (depth={}, capacity={}, filled={})",
            self.depth, self.capacity, self.next_index
        );
        println!("{}", "=".repeat(64));
        for level in 0..=self.depth {
            let start = 1 << level;
            let end   = 1 << (level + 1);
            let row: Vec<String> = self.tree[start..end]
                .iter()
                .map(|h| {
                    let s = hex::encode(h);
                    if short { s[..8].to_string() } else { s }
                })
                .collect();
            let label = if level == 0 {
                "root".to_string()
            } else {
                format!("L{}  ", level)
            };
            println!("  {}: {}", label, row.join("  "));
        }
        println!();
    }

    fn set_leaf(&mut self, leaf_index: usize, data: &[u8]) {
        let node = (1 << self.depth) + leaf_index;
        self.tree[node] = hash_leaf(data);
        self.propagate(node);
    }

    fn propagate(&mut self, mut node: usize) {
        node /= 2;
        while node >= 1 {
            self.tree[node] = hash_pair(&self.tree[2 * node], &self.tree[2 * node + 1]);
            node /= 2;
        }
    }
}
