extern int leaf_answer(void);

int mid_answer(void) {
    return leaf_answer() + 1;
}
